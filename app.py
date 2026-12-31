import base64
import binascii
from contextlib import contextmanager
from datetime import datetime
import os
import re
import secrets
import time
import unicodedata

from authlib.integrations.flask_client import OAuth
from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash
import psycopg2
import psycopg2.extras

app = Flask(__name__)
# Clé secrète pour sécuriser les sessions utilisateur
app.secret_key = os.environ['SECRET_KEY']

# Configuration OAuth Google
GOOGLE_CLIENT_ID = os.environ['GOOGLE_CLIENT_ID']
GOOGLE_CLIENT_SECRET = os.environ['GOOGLE_CLIENT_SECRET']

oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=GOOGLE_CLIENT_ID,
    client_secret=GOOGLE_CLIENT_SECRET,
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email profile'},
)

# URL de connexion PostgreSQL (Supabase)
DATABASE_URL = os.environ['DATABASE_URL']


ITEM_TYPES_SHOPPING = ('ingredient', 'household')
ITEM_TYPES_STOCK = ('ingredient', 'household', 'recipe')
# Accès de secours (indépendant de Google) : empreinte de la phrase secrète, à définir dans les
# variables d'environnement de l'hébergeur (voir generer_hash_secours.py). Vide = accès désactivé.
RECOVERY_PASSWORD_HASH = os.environ.get('RECOVERY_PASSWORD_HASH', '').strip()
RECOVERY_SESSION_SECONDS = 2 * 60 * 60    # une session de secours dure 2 h
RECOVERY_WINDOW_SECONDS = 15 * 60         # fenêtre de comptage des échecs
RECOVERY_MAX_FAILURES_PER_IP = 5
RECOVERY_MAX_FAILURES_GLOBAL = 20
recovery_failures = []                    # [(horodatage, ip)] : en mémoire, propre à chaque processus

# Emplacements créés au premier démarrage (ensuite gérés dans Paramètres > Emplacements)
DEFAULT_LOCATIONS = (
    ('Frigo', 'מקרר', '🧊'),
    ('Congélateur', 'מקפיא', '❄️'),
    ('Placard', 'ארון', '🥫'),
    ('Buanderie', 'חדר כביסה', '🧺'),
    ('Panier à étages', 'סל קומות', '🧅'),
)
# Filet de sécurité : utilisé seulement si la table allowed_users est absente ou vide
# (la liste réelle se gère dans Paramètres > Utilisateurs)
DEFAULT_ALLOWED_USERS = (
    'yelfersi@gmail.com',
    'e.0548041564@gmail.com',
    'edenrelfersi@gmail.com',
)


# --- OUTILS ---
def get_db_connection():
  return psycopg2.connect(
      DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor
  )


@contextmanager
def db():
  """Ouvre une connexion, fournit un curseur, commit à la fin (rollback si erreur)."""
  conn = get_db_connection()
  try:
    cursor = conn.cursor()
    yield cursor
    conn.commit()
  except Exception:
    conn.rollback()
    raise
  finally:
    conn.close()


def to_int_or_none(value):
  try:
    return int(value) if value not in (None, '') else None
  except (TypeError, ValueError):
    return None


def clean_item_type(value, allowed):
  return value if value in allowed else 'ingredient'


def clean_ingredients(raw_list):
  """Nettoie une liste d'ingrédients : espaces, vides, doublons (insensible à la casse)."""
  seen = set()
  result = []
  for raw in raw_list or []:
    name = str(raw).strip()
    if name and name.lower() not in seen:
      seen.add(name.lower())
      result.append(name)
  return result


def norm_text(value):
  """Normalise un mot pour les comparaisons : casse, accents, voyelles hébraïques, apostrophes.

  Doit rester identique à la fonction norm() du JavaScript (index.html).
  """
  s = str(value or '').lower().replace('\u0153', 'oe')
  s = re.sub('[\u05f3\u2019\u2018`\u00b4]', "'", s)
  s = unicodedata.normalize('NFD', s)
  s = re.sub('[\u0300-\u036f\u0591-\u05c7]', '', s)
  return re.sub(r'\s+', ' ', s).strip()


def stem_word(word):
  """Ramène un mot à une forme sans pluriel (règles simples, français et hébreu).

  Doit rester identique à stemWord() du JavaScript (index.html).
  """
  if re.fullmatch('[\u05d0-\u05ea]+', word):
    # Hébreu : lettres finales ramenées à la forme normale (אדום = אדומים)
    word = word.translate(str.maketrans('\u05da\u05dd\u05df\u05e3\u05e5', '\u05db\u05de\u05e0\u05e4\u05e6'))
    if len(word) >= 5 and (word.endswith('\u05d9\u05de') or word.endswith('\u05d5\u05ea')):
      word = word[:-2]      # pluriels -ים / -ות
    elif len(word) >= 4 and word.endswith('\u05d4'):
      word = word[:-1]      # féminin singulier -ה (עגבנייה / עגבניות)
    elif len(word) >= 5 and word.endswith('\u05d9\u05ea'):
      word = word[:-1]      # féminin singulier -ית (צנונית / צנוניות)
    return word.replace('\u05d9\u05d9', '\u05d9')
  if re.fullmatch('[a-z]+', word) and len(word) >= 4 and word[-1] in 'sx' and not word.endswith('ss'):
    return word[:-1]        # tomates, gâteaux, œufs...
  return word


def stem_text(value):
  words = [w for w in re.split(r"[\s\-']+", norm_text(value)) if w]
  return ' '.join(stem_word(w) for w in words)


def load_term_index(cursor):
  """Retourne (exact, racines) : {mot normalisé: id} et {mot sans pluriel: id}."""
  cursor.execute('SELECT id, fr, he FROM terms ORDER BY id')
  exact, stems = {}, {}
  for row in cursor.fetchall():
    for word in (row['fr'], row['he']):
      if word:
        exact[norm_text(word)] = row['id']
        stems.setdefault(stem_text(word), row['id'])
  return exact, stems


def find_term_id(name, index):
  """Id du terme correspondant : mot exact d'abord, puis mot sans pluriel."""
  exact, stems = index
  return exact.get(norm_text(name)) or stems.get(stem_text(name))


def item_key(name, index):
  """Clé de comparaison d'un article : le terme du glossaire s'il existe, sinon le nom sans pluriel.

  Ainsi « lait », « חלב » (et « tomate » / « tomates ») donnent la même clé.
  """
  term_id = find_term_id(name, index)
  return ('t', term_id) if term_id else ('n', stem_text(name))


_allowed_cache = {'at': 0.0, 'emails': set()}


def get_allowed_emails(max_age=0):
  """Comptes Google autorisés : table allowed_users, avec repli sur la liste par défaut.

  Le repli évite de se retrouver enfermé dehors si la table n'existe pas encore ou est vide.
  max_age > 0 : réutilise la dernière lecture si elle a moins de max_age secondes.
  """
  now = time.time()
  if max_age and _allowed_cache['emails'] and now - _allowed_cache['at'] < max_age:
    return _allowed_cache['emails']
  try:
    with db() as cursor:
      cursor.execute('SELECT lower(email) AS email FROM allowed_users')
      emails = {row['email'] for row in cursor.fetchall()}
  except Exception:
    emails = set()
  emails = emails or {email.lower() for email in DEFAULT_ALLOWED_USERS}
  _allowed_cache.update(at=now, emails=emails)
  return emails


def init_db():
  with db() as cursor:
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS shopping_list (
          id SERIAL PRIMARY KEY,
          name TEXT NOT NULL,
          quantity TEXT,
          estimated_price REAL DEFAULT 0.0,
          item_type TEXT DEFAULT 'ingredient',
          bought INTEGER DEFAULT 0
      )
    """)
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS inventory (
          id SERIAL PRIMARY KEY,
          name TEXT NOT NULL,
          quantity TEXT,
          location TEXT NOT NULL,
          expiry_date TEXT,
          item_type TEXT DEFAULT 'ingredient',
          recipe_id BIGINT NULL
      )
    """)
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS expenses (
          id SERIAL PRIMARY KEY,
          description TEXT NOT NULL,
          amount REAL NOT NULL,
          date TEXT NOT NULL
      )
    """)
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS recipes (
          id BIGSERIAL PRIMARY KEY,
          name TEXT NOT NULL,
          created_at TIMESTAMPTZ DEFAULT now()
      )
    """)
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS recipe_ingredients (
          id BIGSERIAL PRIMARY KEY,
          recipe_id BIGINT NOT NULL,
          ingredient_name TEXT NOT NULL
      )
    """)
    # V7 : emplacements de rangement
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS locations (
          id BIGSERIAL PRIMARY KEY,
          name_fr TEXT,
          name_he TEXT,
          icon TEXT,
          sort_order INTEGER NOT NULL DEFAULT 0,
          created_at TIMESTAMPTZ DEFAULT now(),
          CONSTRAINT locations_has_a_name CHECK (name_fr IS NOT NULL OR name_he IS NOT NULL)
      )
    """)
    cursor.execute('SELECT count(*) AS n FROM locations')
    if cursor.fetchone()['n'] == 0:
      for position, (name_fr, name_he, icon) in enumerate(DEFAULT_LOCATIONS, start=1):
        cursor.execute(
            'INSERT INTO locations (name_fr, name_he, icon, sort_order) VALUES (%s, %s, %s, %s)',
            (name_fr, name_he, icon, position * 10),
        )
    # V6 : comptes Google autorisés
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS allowed_users (
          id BIGSERIAL PRIMARY KEY,
          email TEXT NOT NULL,
          created_at TIMESTAMPTZ DEFAULT now()
      )
    """)
    cursor.execute(
        'CREATE UNIQUE INDEX IF NOT EXISTS allowed_users_email_uniq ON allowed_users (lower(email))'
    )
    cursor.execute(
        'ALTER TABLE allowed_users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE'
    )
    for default_email in DEFAULT_ALLOWED_USERS:
      cursor.execute(
          'INSERT INTO allowed_users (email) SELECT %s WHERE NOT EXISTS '
          '(SELECT 1 FROM allowed_users WHERE lower(email) = lower(%s))',
          (default_email, default_email),
      )
    # V3 : glossaire bilingue (le contenu de départ est dans migration_v3.sql)
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS terms (
          id BIGSERIAL PRIMARY KEY,
          fr TEXT,
          he TEXT,
          source TEXT NOT NULL DEFAULT 'manual',
          created_at TIMESTAMPTZ DEFAULT now(),
          CONSTRAINT terms_has_a_name CHECK (fr IS NOT NULL OR he IS NOT NULL)
      )
    """)
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS categories (
          id BIGSERIAL PRIMARY KEY,
          name_fr TEXT,
          name_he TEXT,
          icon TEXT,
          sort_order INTEGER NOT NULL DEFAULT 0,
          created_at TIMESTAMPTZ DEFAULT now(),
          CONSTRAINT categories_has_a_name CHECK (name_fr IS NOT NULL OR name_he IS NOT NULL)
      )
    """)
    cursor.execute(
        'ALTER TABLE terms ADD COLUMN IF NOT EXISTS category_id BIGINT REFERENCES categories(id) ON DELETE SET NULL'
    )
    # V9 : dessin choisi pour un mot du glossaire (vide = choix automatique)
    cursor.execute('ALTER TABLE terms ADD COLUMN IF NOT EXISTS icon TEXT')
    # V10 : photo d'un mot du glossaire. Rangée à part pour que le glossaire reste léger à charger ;
    # image_v change à chaque nouvelle photo (vide = pas de photo).
    cursor.execute('ALTER TABLE terms ADD COLUMN IF NOT EXISTS image_v BIGINT')
    cursor.execute("""
      CREATE TABLE IF NOT EXISTS term_images (
          term_id BIGINT PRIMARY KEY REFERENCES terms(id) ON DELETE CASCADE,
          mime TEXT NOT NULL,
          data BYTEA NOT NULL
      )
    """)
    cursor.execute('ALTER TABLE term_images ENABLE ROW LEVEL SECURITY')
    # V2 : lien entre un article acheté et la ligne créée en stock
    cursor.execute(
        'ALTER TABLE shopping_list ADD COLUMN IF NOT EXISTS inventory_id BIGINT NULL'
    )
    # V8 : date d'entrée en stock (sert à estimer la péremption). En deux temps, pour que
    # les articles déjà en stock restent sans date au lieu de prendre celle du jour.
    cursor.execute('ALTER TABLE inventory ADD COLUMN IF NOT EXISTS added_on TEXT')
    cursor.execute(
        "ALTER TABLE inventory ALTER COLUMN added_on SET DEFAULT to_char(CURRENT_DATE, 'YYYY-MM-DD')"
    )


# --- GESTION DE LA SÉCURITÉ ---
def is_recovery_session():
  """Session ouverte avec l'accès de secours, et encore valable (2 h)."""
  user = session.get('user') or {}
  return bool(user.get('recovery')) and time.time() - session.get('recovery_at', 0) < RECOVERY_SESSION_SECONDS


@app.before_request
def require_login():
  if request.endpoint in ('login', 'auth_google', 'auth_callback', 'static', 'recovery'):
    return None
  user = session.get('user')
  if user and user.get('recovery'):
    if is_recovery_session():
      return None
    session.clear()   # session de secours expirée
    user = None
  elif user and (user.get('email') or '').lower() not in get_allowed_emails(max_age=30):
    session.clear()   # compte retiré de la liste : sa session ouverte est coupée (sous 30 s)
    user = None
  if not user:
    if request.path.startswith('/api/'):
      return jsonify({'status': 'error', 'message': 'Session expirée : reconnecte-toi.'}), 401
    return redirect(url_for('login'))
  return None


@app.route('/login')
def login():
  return render_template('login.html', recovery_enabled=bool(RECOVERY_PASSWORD_HASH))


# --- ACCÈS DE SECOURS ---
def client_ip():
  forwarded = request.headers.get('X-Forwarded-For', '').split(',')[0].strip()
  return forwarded or request.remote_addr or ''


def count_recent_failures(ip=None):
  cutoff = time.time() - RECOVERY_WINDOW_SECONDS
  recovery_failures[:] = [f for f in recovery_failures if f[0] > cutoff]
  return sum(1 for _, failure_ip in recovery_failures if ip is None or failure_ip == ip)


@app.route('/recovery', methods=['GET', 'POST'])
def recovery():
  if not RECOVERY_PASSWORD_HASH:
    return 'Page introuvable.', 404
  ip = client_ip()

  if request.method == 'GET':
    session['recovery_csrf'] = secrets.token_urlsafe(16)
    return render_template('recovery.html', csrf=session['recovery_csrf'], error=None)

  expected_csrf = session.pop('recovery_csrf', None)
  if not expected_csrf or not secrets.compare_digest(expected_csrf, request.form.get('csrf', '')):
    session['recovery_csrf'] = secrets.token_urlsafe(16)
    return render_template('recovery.html', csrf=session['recovery_csrf'],
                           error='Formulaire expiré : réessaie.'), 400

  if (count_recent_failures(ip) >= RECOVERY_MAX_FAILURES_PER_IP
      or count_recent_failures() >= RECOVERY_MAX_FAILURES_GLOBAL):
    app.logger.warning('Accès de secours : trop de tentatives (ip=%s)', ip)
    session['recovery_csrf'] = secrets.token_urlsafe(16)
    return render_template('recovery.html', csrf=session['recovery_csrf'],
                           error='Trop de tentatives. Réessaie dans quelques minutes.'), 429

  if check_password_hash(RECOVERY_PASSWORD_HASH, request.form.get('password', '')):
    recovery_failures[:] = [f for f in recovery_failures if f[1] != ip]
    session.clear()
    session['user'] = {'email': 'acces-de-secours', 'name': 'Accès de secours', 'recovery': True}
    session['recovery_at'] = int(time.time())
    app.logger.warning('Accès de secours : connexion réussie (ip=%s)', ip)
    return redirect(url_for('index'))

  recovery_failures.append((time.time(), ip))
  app.logger.warning('Accès de secours : échec (ip=%s)', ip)
  session['recovery_csrf'] = secrets.token_urlsafe(16)
  return render_template('recovery.html', csrf=session['recovery_csrf'],
                         error='Phrase secrète incorrecte.'), 401


@app.route('/auth/google')
def auth_google():
  redirect_uri = url_for('auth_callback', _external=True)
  return google.authorize_redirect(redirect_uri)


@app.route('/auth/callback')
def auth_callback():
  token = google.authorize_access_token()
  user_info = token.get('userinfo')
  email = user_info.get('email')

  if (email or '').lower() not in get_allowed_emails():
    return (
        f"Accès refusé ({email}) : tu n'as pas l'autorisation d'accéder à ce"
        ' garde-manger.',
        403,
    )

  session['user'] = user_info
  return redirect(url_for('index'))


@app.route('/logout')
def logout():
  session.pop('user', None)
  return redirect(url_for('login'))


# --- ROUTES PRINCIPALES ---
@app.route('/')
def index():
  return render_template('index.html', user=session.get('user'), recovery=is_recovery_session())


# --- API : LISTE DE COURSES ---
@app.route('/api/shopping', methods=['GET', 'POST'])
def handle_shopping():
  if request.method == 'POST':
    data = request.json or {}
    with db() as cursor:
      cursor.execute(
          """
          INSERT INTO shopping_list (name, quantity, estimated_price, item_type)
          VALUES (%s, %s, %s, %s)
          """,
          (
              data.get('name', '').strip(),
              data.get('quantity', ''),
              float(data.get('estimated_price') or 0),
              clean_item_type(data.get('item_type'), ITEM_TYPES_SHOPPING),
          ),
      )
    return jsonify({'status': 'success'})

  with db() as cursor:
    cursor.execute('SELECT * FROM shopping_list ORDER BY bought ASC, id DESC')
    rows = cursor.fetchall()
  return jsonify([dict(row) for row in rows])


@app.route('/api/shopping/<int:item_id>', methods=['PUT', 'DELETE'])
def update_shopping(item_id):
  with db() as cursor:
    if request.method == 'PUT':
      # Modification du contenu uniquement (l'état "acheté" passe par /buy et /unbuy)
      data = request.json or {}
      cursor.execute(
          """
          UPDATE shopping_list
          SET name = %s, quantity = %s, estimated_price = %s, item_type = %s
          WHERE id = %s
          """,
          (
              data.get('name'),
              data.get('quantity'),
              float(data.get('estimated_price') or 0),
              clean_item_type(data.get('item_type'), ITEM_TYPES_SHOPPING),
              item_id,
          ),
      )
    else:
      cursor.execute('DELETE FROM shopping_list WHERE id = %s', (item_id,))
  return jsonify({'status': 'success'})


@app.route('/api/shopping/<int:item_id>/buy', methods=['POST'])
def buy_shopping(item_id):
  """Coche un article : il est marqué acheté et ajouté automatiquement au stock."""
  data = request.json or {}
  location = data.get('location') or 'Placard'
  expiry_date = data.get('expiry_date') or ''

  with db() as cursor:
    cursor.execute('SELECT * FROM shopping_list WHERE id = %s', (item_id,))
    item = cursor.fetchone()
    if not item:
      return jsonify({'status': 'error', 'message': 'Article introuvable'}), 404

    # Évite un doublon en stock si l'article est déjà acheté et lié
    if item['bought'] and item.get('inventory_id'):
      return jsonify({'status': 'success', 'already': True})

    cursor.execute(
        """
        INSERT INTO inventory (name, quantity, location, expiry_date, item_type, recipe_id)
        VALUES (%s, %s, %s, %s, %s, NULL)
        RETURNING id
        """,
        (
            item['name'],
            item['quantity'] or '',
            location,
            expiry_date,
            clean_item_type(item['item_type'], ITEM_TYPES_STOCK),
        ),
    )
    inventory_id = cursor.fetchone()['id']
    cursor.execute(
        'UPDATE shopping_list SET bought = 1, inventory_id = %s WHERE id = %s',
        (inventory_id, item_id),
    )
  return jsonify({'status': 'success'})


@app.route('/api/shopping/<int:item_id>/unbuy', methods=['POST'])
def unbuy_shopping(item_id):
  """Décoche un article : annule l'achat et retire la ligne de stock créée."""
  with db() as cursor:
    cursor.execute('SELECT * FROM shopping_list WHERE id = %s', (item_id,))
    item = cursor.fetchone()
    if not item:
      return jsonify({'status': 'error', 'message': 'Article introuvable'}), 404
    if item.get('inventory_id'):
      cursor.execute('DELETE FROM inventory WHERE id = %s', (item['inventory_id'],))
    cursor.execute(
        'UPDATE shopping_list SET bought = 0, inventory_id = NULL WHERE id = %s',
        (item_id,),
    )
  return jsonify({'status': 'success'})


@app.route('/api/shopping/clear-bought', methods=['DELETE'])
def clear_bought_shopping():
  """Supprime de la liste tous les articles déjà achetés (le stock n'est pas touché)."""
  with db() as cursor:
    cursor.execute('DELETE FROM shopping_list WHERE bought = 1')
    deleted = cursor.rowcount
  return jsonify({'status': 'success', 'deleted': deleted})


# --- API : RECETTES ---
RECIPES_WITH_INGREDIENTS_SQL = """
    SELECT
        r.id,
        r.name,
        COALESCE(
            array_agg(ri.ingredient_name ORDER BY ri.id)
                FILTER (WHERE ri.id IS NOT NULL),
            ARRAY[]::text[]
        ) AS ingredients
    FROM recipes r
    LEFT JOIN recipe_ingredients ri ON ri.recipe_id = r.id
    GROUP BY r.id, r.name
    ORDER BY lower(r.name)
"""


def parse_recipes_text(text):
  """Transforme un texte en liste de recettes.

  Formats acceptés (recettes séparées par une ligne vide) :
      Gratin dauphinois          Soupe : carotte, poireau, oignon
      - pommes de terre
      - crème
  """
  recipes = []
  blocks = re.split(r'\n\s*\n', text.replace('\r\n', '\n').replace('\r', '\n').strip())
  bullet = re.compile(r'^\s*(?:[-*\u2022\u2013]|\d+[.)])\s*')

  for block in blocks:
    lines = [line.strip() for line in block.split('\n') if line.strip()]
    if not lines:
      continue

    first = lines[0].lstrip('#*').strip()
    ingredients = []
    if ':' in first:
      name, rest = first.split(':', 1)
      ingredients += [part for part in re.split(r'[;,]', rest) if part.strip()]
    else:
      name = first
    name = name.strip()
    if not name:
      continue

    for line in lines[1:]:
      ingredients.append(bullet.sub('', line))

    recipes.append({'name': name, 'ingredients': clean_ingredients(ingredients)})
  return recipes


@app.route('/api/recipes', methods=['GET'])
def get_recipes():
  with db() as cursor:
    cursor.execute(RECIPES_WITH_INGREDIENTS_SQL)
    rows = cursor.fetchall()
  return jsonify([dict(row) for row in rows])


@app.route('/api/recipes', methods=['POST'])
def create_recipe():
  data = request.json or {}
  name = (data.get('name') or '').strip()
  if not name:
    return jsonify({'status': 'error', 'message': 'Le nom est obligatoire'}), 400

  with db() as cursor:
    cursor.execute(
        'INSERT INTO recipes (name) VALUES (%s) RETURNING id', (name,)
    )
    recipe_id = cursor.fetchone()['id']
    for ingredient in clean_ingredients(data.get('ingredients')):
      cursor.execute(
          'INSERT INTO recipe_ingredients (recipe_id, ingredient_name) VALUES (%s, %s)',
          (recipe_id, ingredient),
      )
  return jsonify({'status': 'success', 'id': recipe_id})


@app.route('/api/recipes/<int:recipe_id>', methods=['PUT', 'DELETE'])
def update_recipe(recipe_id):
  with db() as cursor:
    if request.method == 'PUT':
      data = request.json or {}
      name = (data.get('name') or '').strip()
      if not name:
        return jsonify({'status': 'error', 'message': 'Le nom est obligatoire'}), 400
      cursor.execute('UPDATE recipes SET name = %s WHERE id = %s', (name, recipe_id))
      # La liste d'ingrédients est remplacée par celle reçue
      cursor.execute('DELETE FROM recipe_ingredients WHERE recipe_id = %s', (recipe_id,))
      for ingredient in clean_ingredients(data.get('ingredients')):
        cursor.execute(
            'INSERT INTO recipe_ingredients (recipe_id, ingredient_name) VALUES (%s, %s)',
            (recipe_id, ingredient),
        )
    else:
      cursor.execute('DELETE FROM recipe_ingredients WHERE recipe_id = %s', (recipe_id,))
      # Les plats en stock restent, mais ne sont plus liés à une recette
      cursor.execute('UPDATE inventory SET recipe_id = NULL WHERE recipe_id = %s', (recipe_id,))
      cursor.execute('DELETE FROM recipes WHERE id = %s', (recipe_id,))
  return jsonify({'status': 'success'})


@app.route('/api/recipes/<int:recipe_id>/ingredients')
def get_recipe_ingredients(recipe_id):
  with db() as cursor:
    cursor.execute(
        """
        SELECT ingredient_name
        FROM recipe_ingredients
        WHERE recipe_id = %s
        ORDER BY id
        """,
        (recipe_id,),
    )
    rows = cursor.fetchall()
  return jsonify([row['ingredient_name'] for row in rows])


@app.route('/api/recipes/import', methods=['POST'])
def import_recipes():
  data = request.json or {}
  parsed = parse_recipes_text(data.get('text') or '')
  if not parsed:
    return jsonify({'status': 'error', 'message': 'Aucune recette détectée'}), 400

  imported, skipped = [], []
  with db() as cursor:
    cursor.execute('SELECT lower(name) AS n FROM recipes')
    existing = {row['n'] for row in cursor.fetchall()}

    for recipe in parsed:
      key = recipe['name'].lower()
      if key in existing:
        skipped.append(recipe['name'])
        continue
      existing.add(key)
      cursor.execute(
          'INSERT INTO recipes (name) VALUES (%s) RETURNING id', (recipe['name'],)
      )
      recipe_id = cursor.fetchone()['id']
      for ingredient in recipe['ingredients']:
        cursor.execute(
            'INSERT INTO recipe_ingredients (recipe_id, ingredient_name) VALUES (%s, %s)',
            (recipe_id, ingredient),
        )
      imported.append(recipe['name'])

  return jsonify({'status': 'success', 'imported': imported, 'skipped': skipped})


# --- API : INVENTAIRE ---
@app.route('/api/inventory', methods=['GET', 'POST'])
def handle_inventory():
  if request.method == 'POST':
    data = request.json or {}
    item_type = clean_item_type(data.get('item_type'), ITEM_TYPES_STOCK)
    # Seul un plat préparé peut être lié à une recette
    recipe_id = to_int_or_none(data.get('recipe_id')) if item_type == 'recipe' else None
    with db() as cursor:
      cursor.execute(
          """
          INSERT INTO inventory (name, quantity, location, expiry_date, item_type, recipe_id)
          VALUES (%s, %s, %s, %s, %s, %s)
          """,
          (
              data.get('name', '').strip(),
              data.get('quantity', ''),
              data.get('location', 'Frigo'),
              data.get('expiry_date', ''),
              item_type,
              recipe_id,
          ),
      )
    return jsonify({'status': 'success'})

  with db() as cursor:
    cursor.execute("""
        SELECT i.*, r.name AS recipe_name
        FROM inventory i
        LEFT JOIN recipes r ON r.id = i.recipe_id
        ORDER BY i.location, i.id DESC
    """)
    rows = cursor.fetchall()
  return jsonify([dict(row) for row in rows])


@app.route('/api/inventory/<int:item_id>', methods=['PUT', 'DELETE'])
def update_inventory(item_id):
  with db() as cursor:
    if request.method == 'PUT':
      data = request.json or {}
      item_type = clean_item_type(data.get('item_type'), ITEM_TYPES_STOCK)
      recipe_id = to_int_or_none(data.get('recipe_id')) if item_type == 'recipe' else None
      cursor.execute(
          """
          UPDATE inventory
          SET name = %s, quantity = %s, location = %s, expiry_date = %s,
              item_type = %s, recipe_id = %s
          WHERE id = %s
          """,
          (
              data.get('name'),
              data.get('quantity'),
              data.get('location'),
              data.get('expiry_date'),
              item_type,
              recipe_id,
              item_id,
          ),
      )
      # Envoyée seulement par la fiche de modification (et si la colonne existe : migration_v8.sql)
      if 'added_on' in data:
        cursor.execute(
            'UPDATE inventory SET added_on = %s WHERE id = %s',
            (data.get('added_on') or None, item_id),
        )
    else:
      cursor.execute('DELETE FROM inventory WHERE id = %s', (item_id,))
  return jsonify({'status': 'success'})


@app.route('/api/inventory/<int:item_id>/finish', methods=['POST'])
def finish_inventory(item_id):
  """Marque un article de stock comme terminé et réapprovisionne la liste de courses.

  Corps attendu : {"restock": [{"name": "...", "quantity": "...", "item_type": "..."}]}
  Les articles déjà présents (non achetés) dans la liste de courses ne sont pas dupliqués.
  """
  data = request.json or {}
  restock = data.get('restock') or []

  added, skipped = [], []
  with db() as cursor:
    # Comparaison par produit : « lait » et « חלב » comptent comme un seul article
    index = load_term_index(cursor)
    cursor.execute('SELECT name FROM shopping_list WHERE bought = 0')
    already = {item_key(row['name'], index) for row in cursor.fetchall()}

    for entry in restock:
      name = (entry.get('name') or '').strip()
      if not name:
        continue
      key = item_key(name, index)
      if key in already:
        skipped.append(name)
        continue
      already.add(key)
      cursor.execute(
          """
          INSERT INTO shopping_list (name, quantity, estimated_price, item_type)
          VALUES (%s, %s, 0, %s)
          """,
          (
              name,
              entry.get('quantity') or '',
              clean_item_type(entry.get('item_type'), ITEM_TYPES_SHOPPING),
          ),
      )
      added.append(name)

    cursor.execute('DELETE FROM inventory WHERE id = %s', (item_id,))

  return jsonify({'status': 'success', 'added': added, 'skipped': skipped})


# --- API : BUDGET ---
@app.route('/api/expenses', methods=['GET', 'POST'])
def handle_expenses():
  if request.method == 'POST':
    data = request.json or {}
    date_str = data.get('date') or datetime.now().strftime('%Y-%m-%d')
    with db() as cursor:
      cursor.execute(
          'INSERT INTO expenses (description, amount, date) VALUES (%s, %s, %s)',
          (data['description'], float(data['amount']), date_str),
      )
    return jsonify({'status': 'success'})

  with db() as cursor:
    cursor.execute('SELECT * FROM expenses ORDER BY date DESC, id DESC')
    rows = cursor.fetchall()
  return jsonify([dict(row) for row in rows])


@app.route('/api/expenses/<int:exp_id>', methods=['PUT', 'DELETE'])
def update_expense(exp_id):
  with db() as cursor:
    if request.method == 'PUT':
      data = request.json or {}
      cursor.execute(
          'UPDATE expenses SET description = %s, amount = %s, date = %s WHERE id = %s',
          (
              data.get('description'),
              float(data.get('amount') or 0),
              data.get('date'),
              exp_id,
          ),
      )
    else:
      cursor.execute('DELETE FROM expenses WHERE id = %s', (exp_id,))
  return jsonify({'status': 'success'})


# --- API : GLOSSAIRE BILINGUE ---
def resolve_category_id(cursor, value):
  """Id de rayon valide (ou None s'il n'existe pas)."""
  category_id = to_int_or_none(value)
  if category_id is None:
    return None
  cursor.execute('SELECT 1 FROM categories WHERE id = %s', (category_id,))
  return category_id if cursor.fetchone() else None


def clean_term_payload(data):
  fr = (data.get('fr') or '').strip() or None
  he = (data.get('he') or '').strip() or None
  return fr, he


def save_term_icon(cursor, term_id, data):
  """Enregistre le dessin choisi, seulement s'il est envoyé (colonne créée par migration_v9.sql)."""
  if 'icon' in data:
    icon = (data.get('icon') or '').strip()[:16] or None
    cursor.execute('UPDATE terms SET icon = %s WHERE id = %s', (icon, term_id))


def find_term_conflict(cursor, fr, he, exclude_id=None):
  """Retourne le premier mot déjà utilisé par un autre terme, sinon None."""
  wanted = {norm_text(w): w for w in (fr, he) if w}
  cursor.execute('SELECT id, fr, he FROM terms')
  for row in cursor.fetchall():
    if row['id'] == exclude_id:
      continue
    for word in (row['fr'], row['he']):
      if word and norm_text(word) in wanted:
        return wanted[norm_text(word)]
  return None


@app.route('/api/terms', methods=['GET'])
def get_terms():
  with db() as cursor:
    # SELECT * : le glossaire reste lisible même si migration_v9.sql (colonne icon) n'est pas lancée
    cursor.execute('SELECT * FROM terms ORDER BY lower(coalesce(fr, he))')
    rows = cursor.fetchall()
  fields = ('id', 'fr', 'he', 'category_id', 'icon', 'image_v')
  return jsonify([{key: row[key] for key in fields if key in row} for row in rows])


@app.route('/api/terms', methods=['POST'])
def create_term():
  fr, he = clean_term_payload(request.json or {})
  if not fr and not he:
    return jsonify({'status': 'error', 'message': 'Renseigne au moins un mot.'}), 400
  with db() as cursor:
    conflict = find_term_conflict(cursor, fr, he)
    if conflict:
      return jsonify({'status': 'error',
                      'message': f'« {conflict} » existe déjà dans le glossaire.'}), 409
    cursor.execute(
        "INSERT INTO terms (fr, he, category_id, source) VALUES (%s, %s, %s, 'manual') RETURNING id",
        (fr, he, resolve_category_id(cursor, (request.json or {}).get('category_id'))),
    )
    term_id = cursor.fetchone()['id']
    save_term_icon(cursor, term_id, request.json or {})
  return jsonify({'status': 'success', 'id': term_id})


@app.route('/api/terms/<int:term_id>', methods=['PUT', 'DELETE'])
def update_term(term_id):
  with db() as cursor:
    if request.method == 'PUT':
      fr, he = clean_term_payload(request.json or {})
      if not fr and not he:
        return jsonify({'status': 'error', 'message': 'Renseigne au moins un mot.'}), 400
      conflict = find_term_conflict(cursor, fr, he, exclude_id=term_id)
      if conflict:
        return jsonify({'status': 'error',
                        'message': f'« {conflict} » existe déjà dans le glossaire.'}), 409
      cursor.execute(
          "UPDATE terms SET fr = %s, he = %s, category_id = %s, source = 'manual' WHERE id = %s",
          (fr, he, resolve_category_id(cursor, (request.json or {}).get('category_id')), term_id),
      )
      save_term_icon(cursor, term_id, request.json or {})
    else:
      # Les articles gardent leur nom ; ils perdent simplement leur traduction
      cursor.execute('DELETE FROM terms WHERE id = %s', (term_id,))
  return jsonify({'status': 'success'})


# --- API : PHOTOS DU GLOSSAIRE ---
TERM_IMAGE_MAX_BYTES = 300 * 1024   # la page envoie des photos déjà réduites (environ 20 Ko)


def decode_term_image(data_url):
  """(type, octets) d'une photo reçue en data URL, ou None si ce n'est pas un JPEG ou un PNG."""
  match = re.fullmatch(r'data:image/(?:jpeg|png);base64,([A-Za-z0-9+/=]+)', str(data_url or ''))
  if not match:
    return None
  try:
    raw = base64.b64decode(match.group(1), validate=True)
  except (binascii.Error, ValueError):
    return None
  # Le type est déduit du contenu, pas de ce qui est annoncé
  if raw.startswith(b'\xff\xd8\xff'):
    return 'image/jpeg', raw
  if raw.startswith(b'\x89PNG\r\n\x1a\n'):
    return 'image/png', raw
  return None


@app.route('/api/terms/<int:term_id>/image', methods=['GET'])
def get_term_image(term_id):
  with db() as cursor:
    cursor.execute('SELECT mime, data FROM term_images WHERE term_id = %s', (term_id,))
    row = cursor.fetchone()
  if not row:
    return jsonify({'status': 'error', 'message': 'Pas de photo.'}), 404
  response = Response(bytes(row['data']), mimetype=row['mime'])
  # L'adresse contient ?v=image_v : le navigateur peut garder la photo sans risque
  response.headers['Cache-Control'] = 'private, max-age=31536000, immutable'
  response.headers['X-Content-Type-Options'] = 'nosniff'
  return response


@app.route('/api/terms/<int:term_id>/image', methods=['PUT', 'DELETE'])
def update_term_image(term_id):
  image = None
  if request.method == 'PUT':
    image = decode_term_image((request.json or {}).get('image'))
    if not image:
      return jsonify({'status': 'error', 'message': 'Photo illisible.'}), 400
    if len(image[1]) > TERM_IMAGE_MAX_BYTES:
      return jsonify({'status': 'error', 'message': 'Photo trop lourde.'}), 413
  with db() as cursor:
    cursor.execute('SELECT 1 FROM terms WHERE id = %s', (term_id,))
    if not cursor.fetchone():
      return jsonify({'status': 'error', 'message': 'Mot introuvable.'}), 404
    if image:
      cursor.execute(
          """
          INSERT INTO term_images (term_id, mime, data) VALUES (%s, %s, %s)
          ON CONFLICT (term_id) DO UPDATE SET mime = EXCLUDED.mime, data = EXCLUDED.data
          """,
          (term_id, image[0], psycopg2.Binary(image[1])),
      )
      cursor.execute('UPDATE terms SET image_v = %s WHERE id = %s', (int(time.time() * 1000), term_id))
    else:
      cursor.execute('DELETE FROM term_images WHERE term_id = %s', (term_id,))
      cursor.execute('UPDATE terms SET image_v = NULL WHERE id = %s', (term_id,))
  return jsonify({'status': 'success'})


# --- API : RAYONS (catégories de la liste de courses) ---
def clean_category_payload(data):
  fr = (data.get('name_fr') or '').strip() or None
  he = (data.get('name_he') or '').strip() or None
  icon = (data.get('icon') or '').strip()[:8] or None
  return fr, he, icon


def find_category_conflict(cursor, fr, he, exclude_id=None):
  wanted = {norm_text(w): w for w in (fr, he) if w}
  cursor.execute('SELECT id, name_fr, name_he FROM categories')
  for row in cursor.fetchall():
    if row['id'] == exclude_id:
      continue
    for word in (row['name_fr'], row['name_he']):
      if word and norm_text(word) in wanted:
        return wanted[norm_text(word)]
  return None


@app.route('/api/categories', methods=['GET'])
def get_categories():
  with db() as cursor:
    cursor.execute(
        'SELECT id, name_fr, name_he, icon, sort_order FROM categories ORDER BY sort_order, id'
    )
    rows = cursor.fetchall()
  return jsonify([dict(row) for row in rows])


@app.route('/api/categories', methods=['POST'])
def create_category():
  fr, he, icon = clean_category_payload(request.json or {})
  if not fr and not he:
    return jsonify({'status': 'error', 'message': 'Donne un nom au rayon.'}), 400
  with db() as cursor:
    conflict = find_category_conflict(cursor, fr, he)
    if conflict:
      return jsonify({'status': 'error',
                      'message': f'Le rayon « {conflict} » existe déjà.'}), 409
    cursor.execute(
        """
        INSERT INTO categories (name_fr, name_he, icon, sort_order)
        VALUES (%s, %s, %s, (SELECT COALESCE(MAX(sort_order), 0) + 10 FROM categories))
        RETURNING id
        """,
        (fr, he, icon),
    )
    category_id = cursor.fetchone()['id']
  return jsonify({'status': 'success', 'id': category_id})


@app.route('/api/categories/<int:category_id>', methods=['PUT', 'DELETE'])
def update_category(category_id):
  with db() as cursor:
    if request.method == 'PUT':
      fr, he, icon = clean_category_payload(request.json or {})
      if not fr and not he:
        return jsonify({'status': 'error', 'message': 'Donne un nom au rayon.'}), 400
      conflict = find_category_conflict(cursor, fr, he, exclude_id=category_id)
      if conflict:
        return jsonify({'status': 'error',
                        'message': f'Le rayon « {conflict} » existe déjà.'}), 409
      cursor.execute(
          'UPDATE categories SET name_fr = %s, name_he = %s, icon = %s WHERE id = %s',
          (fr, he, icon, category_id),
      )
    else:
      # Les mots du glossaire gardent leur traduction mais n'ont plus de rayon
      cursor.execute('UPDATE terms SET category_id = NULL WHERE category_id = %s', (category_id,))
      cursor.execute('DELETE FROM categories WHERE id = %s', (category_id,))
  return jsonify({'status': 'success'})


@app.route('/api/categories/reorder', methods=['POST'])
def reorder_categories():
  """Corps attendu : {"ids": [3, 1, 2]} dans le nouvel ordre d'affichage."""
  ids = [to_int_or_none(i) for i in (request.json or {}).get('ids') or []]
  with db() as cursor:
    for position, category_id in enumerate(ids, start=1):
      if category_id is not None:
        cursor.execute(
            'UPDATE categories SET sort_order = %s WHERE id = %s',
            (position * 10, category_id),
        )
  return jsonify({'status': 'success'})


# --- API : EMPLACEMENTS DE RANGEMENT ---
# Le stock mémorise le NOM de l'emplacement (français, sinon hébreu) : renommer
# un emplacement met donc aussi à jour les articles qui y sont rangés.
def location_key(name_fr, name_he):
  return name_fr or name_he


def find_location_conflict(cursor, fr, he, exclude_id=None):
  wanted = {norm_text(w): w for w in (fr, he) if w}
  cursor.execute('SELECT id, name_fr, name_he FROM locations')
  for row in cursor.fetchall():
    if row['id'] == exclude_id:
      continue
    for word in (row['name_fr'], row['name_he']):
      if word and norm_text(word) in wanted:
        return wanted[norm_text(word)]
  return None


@app.route('/api/locations', methods=['GET'])
def get_locations():
  with db() as cursor:
    cursor.execute(
        'SELECT id, name_fr, name_he, icon, sort_order FROM locations ORDER BY sort_order, id'
    )
    rows = cursor.fetchall()
  return jsonify([dict(row) for row in rows])


@app.route('/api/locations', methods=['POST'])
def create_location():
  fr, he, icon = clean_category_payload(request.json or {})
  if not fr and not he:
    return jsonify({'status': 'error', 'message': "Donne un nom à l'emplacement."}), 400
  with db() as cursor:
    conflict = find_location_conflict(cursor, fr, he)
    if conflict:
      return jsonify({'status': 'error',
                      'message': f"L'emplacement « {conflict} » existe déjà."}), 409
    cursor.execute(
        """
        INSERT INTO locations (name_fr, name_he, icon, sort_order)
        VALUES (%s, %s, %s, (SELECT COALESCE(MAX(sort_order), 0) + 10 FROM locations))
        RETURNING id
        """,
        (fr, he, icon),
    )
    location_id = cursor.fetchone()['id']
  return jsonify({'status': 'success', 'id': location_id})


@app.route('/api/locations/<int:location_id>', methods=['PUT', 'DELETE'])
def update_location(location_id):
  with db() as cursor:
    cursor.execute('SELECT name_fr, name_he FROM locations WHERE id = %s', (location_id,))
    current = cursor.fetchone()
    if not current:
      return jsonify({'status': 'error', 'message': 'Emplacement introuvable.'}), 404
    old_key = location_key(current['name_fr'], current['name_he'])

    if request.method == 'PUT':
      fr, he, icon = clean_category_payload(request.json or {})
      if not fr and not he:
        return jsonify({'status': 'error', 'message': "Donne un nom à l'emplacement."}), 400
      conflict = find_location_conflict(cursor, fr, he, exclude_id=location_id)
      if conflict:
        return jsonify({'status': 'error',
                        'message': f"L'emplacement « {conflict} » existe déjà."}), 409
      cursor.execute(
          'UPDATE locations SET name_fr = %s, name_he = %s, icon = %s WHERE id = %s',
          (fr, he, icon, location_id),
      )
      new_key = location_key(fr, he)
      if new_key != old_key:
        cursor.execute('UPDATE inventory SET location = %s WHERE location = %s', (new_key, old_key))
    else:
      cursor.execute('SELECT count(*) AS n FROM inventory WHERE location = %s', (old_key,))
      in_use = cursor.fetchone()['n']
      if in_use:
        return jsonify({'status': 'error',
                        'message': f'{in_use} article(s) sont rangés ici : déplace-les d\'abord.'}), 409
      cursor.execute('SELECT count(*) AS n FROM locations')
      if cursor.fetchone()['n'] <= 1:
        return jsonify({'status': 'error',
                        'message': 'Il doit rester au moins un emplacement.'}), 400
      cursor.execute('DELETE FROM locations WHERE id = %s', (location_id,))
  return jsonify({'status': 'success'})


@app.route('/api/locations/reorder', methods=['POST'])
def reorder_locations():
  ids = [to_int_or_none(i) for i in (request.json or {}).get('ids') or []]
  with db() as cursor:
    for position, location_id in enumerate(ids, start=1):
      if location_id is not None:
        cursor.execute(
            'UPDATE locations SET sort_order = %s WHERE id = %s', (position * 10, location_id)
        )
  return jsonify({'status': 'success'})


# --- API : COMPTES GOOGLE AUTORISÉS ---
# Règles : tant qu'aucun administrateur n'est défini, tout compte autorisé peut gérer la liste
# (et peut réclamer le rôle). Dès qu'un administrateur existe, lui seul ajoute ou retire des
# comptes, et l'administrateur ne peut être retiré par personne depuis l'application.
EMAIL_PATTERN = re.compile(r'[^@\s]+@[^@\s]+\.[^@\s]+')


def current_email():
  return ((session.get('user') or {}).get('email') or '').lower()


def admin_status(cursor):
  """(un administrateur existe ?, le compte connecté est-il administrateur ?)"""
  cursor.execute('SELECT lower(email) AS email FROM allowed_users WHERE is_admin')
  admins = {row['email'] for row in cursor.fetchall()}
  return bool(admins), is_recovery_session() or current_email() in admins


def forbidden(message):
  return jsonify({'status': 'error', 'message': message}), 403


@app.route('/api/users', methods=['GET'])
def get_users():
  with db() as cursor:
    cursor.execute('SELECT id, email, is_admin FROM allowed_users ORDER BY is_admin DESC, lower(email)')
    rows = cursor.fetchall()
  return jsonify([dict(row) for row in rows])


@app.route('/api/users', methods=['POST'])
def create_user():
  email = ((request.json or {}).get('email') or '').strip().lower()
  if not EMAIL_PATTERN.fullmatch(email):
    return jsonify({'status': 'error', 'message': 'Adresse e-mail invalide.'}), 400
  with db() as cursor:
    has_admin, me_admin = admin_status(cursor)
    if has_admin and not me_admin:
      return forbidden("Seul l'administrateur peut ajouter des comptes.")
    cursor.execute('SELECT 1 FROM allowed_users WHERE lower(email) = %s', (email,))
    if cursor.fetchone():
      return jsonify({'status': 'error', 'message': f'{email} est déjà autorisé.'}), 409
    cursor.execute('INSERT INTO allowed_users (email) VALUES (%s) RETURNING id', (email,))
    user_id = cursor.fetchone()['id']
  _allowed_cache['at'] = 0.0
  return jsonify({'status': 'success', 'id': user_id})


@app.route('/api/users/<int:user_id>', methods=['DELETE'])
def delete_user(user_id):
  with db() as cursor:
    has_admin, me_admin = admin_status(cursor)
    if has_admin and not me_admin:
      return forbidden("Seul l'administrateur peut retirer des comptes.")
    cursor.execute('SELECT email, is_admin FROM allowed_users WHERE id = %s', (user_id,))
    row = cursor.fetchone()
    if not row:
      return jsonify({'status': 'error', 'message': 'Compte introuvable.'}), 404
    if row['is_admin'] and not is_recovery_session():
      return forbidden("L'administrateur ne peut pas être retiré.")
    if row['email'].lower() == current_email():
      return jsonify({'status': 'error',
                      'message': 'Tu ne peux pas retirer ton propre accès.'}), 400
    cursor.execute('SELECT count(*) AS n FROM allowed_users')
    if cursor.fetchone()['n'] <= 1:
      return jsonify({'status': 'error',
                      'message': 'Il doit rester au moins un compte autorisé.'}), 400
    cursor.execute('DELETE FROM allowed_users WHERE id = %s', (user_id,))
  _allowed_cache['at'] = 0.0
  return jsonify({'status': 'success'})


@app.route('/api/users/<int:user_id>/admin', methods=['POST'])
def set_admin(user_id):
  """Désigne l'administrateur (et un seul). Réservé à l'accès de secours."""
  if not is_recovery_session():
    return forbidden("Réservé à l'accès de secours.")
  with db() as cursor:
    cursor.execute('SELECT 1 FROM allowed_users WHERE id = %s', (user_id,))
    if not cursor.fetchone():
      return jsonify({'status': 'error', 'message': 'Compte introuvable.'}), 404
    cursor.execute('UPDATE allowed_users SET is_admin = FALSE WHERE is_admin')
    cursor.execute('UPDATE allowed_users SET is_admin = TRUE WHERE id = %s', (user_id,))
  return jsonify({'status': 'success'})


@app.route('/api/users/claim-admin', methods=['POST'])
def claim_admin():
  """Devenir administrateur : possible uniquement tant qu'aucun administrateur n'existe."""
  if is_recovery_session():
    return jsonify({'status': 'error',
                    'message': 'Depuis l\'accès de secours, utilise « Définir admin » sur un compte.'}), 400
  email = current_email()
  if not email:
    return jsonify({'status': 'error', 'message': 'Connexion requise.'}), 400
  with db() as cursor:
    has_admin, _ = admin_status(cursor)
    if has_admin:
      return jsonify({'status': 'error', 'message': 'Un administrateur existe déjà.'}), 409
    cursor.execute('UPDATE allowed_users SET is_admin = TRUE WHERE lower(email) = %s', (email,))
    if cursor.rowcount == 0:
      # Compte autorisé via la liste de repli, pas encore présent dans la table
      cursor.execute('INSERT INTO allowed_users (email, is_admin) VALUES (%s, TRUE)', (email,))
  return jsonify({'status': 'success'})


if __name__ == '__main__':
  init_db()
  app.run(host='0.0.0.0', port=5000, debug=True)
