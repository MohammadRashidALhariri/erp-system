#!/usr/bin/env python3
"""
نظام ERP - إدارة أصول المؤسسة
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, make_response
import sqlite3, json, os, datetime, hashlib, secrets, shutil, threading, time
from functools import wraps
from collections import defaultdict

app = Flask(__name__)

# ── مسارات البيانات (Render: /data — محلي: نفس المجلد) ───────────────────────
_DATA_DIR = '/data' if os.path.isdir('/data') else os.path.dirname(__file__)
DB_PATH   = os.path.join(_DATA_DIR, "erp_data.db")
_KEY_FILE = os.path.join(_DATA_DIR, '.secret_key')

# ── Secret Key ثابت (لا يتغير عند كل تشغيل) ──────────────────────────────────
if os.path.exists(_KEY_FILE):
    with open(_KEY_FILE) as f:
        app.secret_key = f.read().strip()
else:
    _new_key = secrets.token_hex(32)
    with open(_KEY_FILE, 'w') as f:
        f.write(_new_key)
    app.secret_key = _new_key

# ── Session timeout: 8 ساعات ──────────────────────────────────────────────────
app.permanent_session_lifetime = datetime.timedelta(hours=8)

# ── Rate Limiting لمنع Brute Force ────────────────────────────────────────────
_login_attempts = defaultdict(list)  # ip → [timestamps]
_ATTEMPT_LIMIT  = 5
_ATTEMPT_WINDOW = 300  # 5 دقائق

def _is_rate_limited(ip):
    now = time.time()
    attempts = [t for t in _login_attempts[ip] if now - t < _ATTEMPT_WINDOW]
    _login_attempts[ip] = attempts
    return len(attempts) >= _ATTEMPT_LIMIT

def _record_attempt(ip):
    _login_attempts[ip].append(time.time())

def _clear_attempts(ip):
    _login_attempts[ip] = []

# ── Database ───────────────────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # يدعم القراءة المتزامنة من عدة أجهزة
    conn.execute("PRAGMA busy_timeout=10000") # ينتظر 10 ثواني قبل يعطي خطأ "database is locked"
    return conn

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT DEFAULT 'موظف',
        active INTEGER DEFAULT 1,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        action TEXT,
        detail TEXT,
        ip TEXT,
        ts TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        barcode TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        category TEXT DEFAULT 'عام',
        unit TEXT DEFAULT 'قطعة',
        buy_price REAL DEFAULT 0,
        expenses_share REAL DEFAULT 0,
        sell_price REAL DEFAULT 0,
        qty_received INTEGER DEFAULT 0,
        qty_sold INTEGER DEFAULT 0,
        notes TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS expenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        date TEXT NOT NULL,
        description TEXT NOT NULL,
        category TEXT DEFAULT 'أخرى',
        currency TEXT DEFAULT 'دولار',
        amount REAL DEFAULT 0,
        exchange_rate REAL DEFAULT 1,
        notes TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS customers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        phone TEXT DEFAULT '',
        city TEXT DEFAULT '',
        first_visit TEXT DEFAULT '',
        last_visit TEXT DEFAULT '',
        total_purchases REAL DEFAULT 0,
        invoice_count INTEGER DEFAULT 0,
        notes TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS invoices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        invoice_number TEXT UNIQUE NOT NULL,
        customer_name TEXT DEFAULT '',
        date TEXT NOT NULL,
        subtotal REAL DEFAULT 0,
        discount_pct REAL DEFAULT 0,
        discount_reason TEXT DEFAULT 'بدون خصم',
        discount_amount REAL DEFAULT 0,
        total REAL DEFAULT 0,
        currency TEXT DEFAULT '$',
        status TEXT DEFAULT 'مكتملة',
        created_by TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS invoice_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        invoice_id INTEGER,
        barcode TEXT,
        product_name TEXT,
        qty INTEGER,
        unit_price REAL,
        line_total REAL,
        FOREIGN KEY (invoice_id) REFERENCES invoices(id)
    );
    CREATE TABLE IF NOT EXISTS returns (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        return_number TEXT UNIQUE NOT NULL,
        invoice_id INTEGER NOT NULL,
        invoice_number TEXT NOT NULL,
        date TEXT NOT NULL,
        reason TEXT DEFAULT '',
        total_returned REAL DEFAULT 0,
        currency TEXT DEFAULT '$',
        created_by TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now')),
        FOREIGN KEY (invoice_id) REFERENCES invoices(id)
    );
    CREATE TABLE IF NOT EXISTS return_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        return_id INTEGER NOT NULL,
        invoice_item_id INTEGER NOT NULL,
        barcode TEXT,
        product_name TEXT,
        qty_returned INTEGER,
        unit_price REAL,
        line_total REAL,
        FOREIGN KEY (return_id) REFERENCES returns(id)
    );
    CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT
    );
    INSERT OR IGNORE INTO settings VALUES ('company_name', 'المؤسسة التجارية');
    INSERT OR IGNORE INTO settings VALUES ('company_address', 'العنوان');
    INSERT OR IGNORE INTO settings VALUES ('company_phone', '');
    INSERT OR IGNORE INTO settings VALUES ('low_stock_limit', '5');
    INSERT OR IGNORE INTO settings VALUES ('absent_days_warn', '30');
    INSERT OR IGNORE INTO settings VALUES ('absent_days_crit', '90');
    INSERT OR IGNORE INTO settings VALUES ('invoice_currency', '$');
    INSERT OR IGNORE INTO settings VALUES ('invoice_currency_label', 'دولار');
    INSERT OR IGNORE INTO settings VALUES ('backup_path', '');
    INSERT OR IGNORE INTO settings VALUES ('backup_interval_hours', '6');
    """)
    # Migration: add missing columns
    for sql in [
        "ALTER TABLE products ADD COLUMN category TEXT DEFAULT 'عام'",
        "ALTER TABLE invoices ADD COLUMN currency TEXT DEFAULT '$'",
        "ALTER TABLE invoices ADD COLUMN status TEXT DEFAULT 'مكتملة'",
        "ALTER TABLE invoices ADD COLUMN created_by TEXT DEFAULT ''",
        "ALTER TABLE returns ADD COLUMN created_by TEXT DEFAULT ''",
    ]:
        try: c.execute(sql)
        except: pass

    # Default admin if no users exist
    row = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()
    if row['c'] == 0:
        conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?,?,?)",
                     ('admin', hash_pw('admin123'), 'مدير'))
    conn.commit(); conn.close()

init_db()

# ── Auth helpers ───────────────────────────────────────────────────────────────
def current_user():
    return session.get('user')

def is_admin():
    return session.get('role') == 'مدير'

# ── Security Headers على كل response ─────────────────────────────────────────
@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate'
    return response

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user():
            if request.path.startswith('/api/'):
                return jsonify({'ok': False, 'error': 'غير مسجل دخول'}), 401
            return redirect(url_for('login_page'))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user():
            return redirect(url_for('login_page'))
        if not is_admin():
            if request.path.startswith('/api/'):
                return jsonify({'ok': False, 'error': 'هذه العملية تتطلب صلاحيات مدير'}), 403
            return render_template('403.html', company=get_setting('company_name')), 403
        return f(*args, **kwargs)
    return decorated

def log_action(action, detail=''):
    try:
        conn = get_db()
        conn.execute("INSERT INTO audit_log (username, action, detail, ip) VALUES (?,?,?,?)",
                     (current_user() or '?', action, detail, request.remote_addr))
        conn.commit(); conn.close()
    except: pass

def get_setting(key, default=''):
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return row['value'] if row else default

def next_invoice_number():
    conn = get_db()
    row = conn.execute("SELECT COUNT(*) as c FROM invoices").fetchone()
    conn.close()
    return f"INV-{(row['c']+1):04d}"

def next_return_number():
    conn = get_db()
    row = conn.execute("SELECT COUNT(*) as c FROM returns").fetchone()
    conn.close()
    return f"RET-{(row['c']+1):04d}"

PRODUCT_CATEGORIES = ['عام','إلكترونيات','ملابس','أغذية ومشروبات','أثاث وديكور',
                      'أدوات ومعدات','مستلزمات مكتبية','مواد بناء','صحة وجمال','أخرى']
PRODUCT_UNITS = ['قطعة','كرتون','باكيت','علبة','كيلو','لتر','متر','دزينة','طقم','صندوق','رول','حبة']

# ── Auth routes ────────────────────────────────────────────────────────────────
@app.route('/login', methods=['GET','POST'])
def login_page():
    if current_user():
        return redirect('/')
    error = ''
    if request.method == 'POST':
        ip = request.remote_addr
        if _is_rate_limited(ip):
            error = 'تم تجاوز عدد المحاولات. انتظر 5 دقائق وحاول مجدداً.'
            return render_template('login.html', error=error)
        username = request.form.get('username','').strip()[:64]
        password = request.form.get('password','')[:128]
        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username=? AND active=1", (username,)
        ).fetchone()
        conn.close()
        if user and user['password_hash'] == hash_pw(password):
            _clear_attempts(ip)
            session['user'] = user['username']
            session['role'] = user['role']
            session.permanent = True
            log_action('تسجيل دخول', f"الدور: {user['role']}")
            return redirect('/')
        else:
            _record_attempt(ip)
            remaining = max(0, _ATTEMPT_LIMIT - len(_login_attempts[ip]))
            log_action('محاولة دخول فاشلة', f"اسم المستخدم: {username}")
            error = f'اسم المستخدم أو كلمة المرور غير صحيحة ({remaining} محاولة متبقية)'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    log_action('تسجيل خروج')
    session.clear()
    return redirect('/login')

# ── Dashboard ──────────────────────────────────────────────────────────────────
@app.route('/')
@login_required
def dashboard():
    conn = get_db()
    stats = {}
    stats['total_sales']   = conn.execute("SELECT COALESCE(SUM(total),0) as s FROM invoices WHERE status='مكتملة'").fetchone()['s']
    stats['total_returns'] = conn.execute("SELECT COALESCE(SUM(total_returned),0) as s FROM returns").fetchone()['s']
    stats['net_sales']     = stats['total_sales'] - stats['total_returns']
    stats['total_expenses']= conn.execute("SELECT COALESCE(SUM(CAST(amount AS REAL)/NULLIF(exchange_rate,0)),0) as s FROM expenses").fetchone()['s']
    stats['net_profit']    = stats['net_sales'] - stats['total_expenses']
    stats['invoice_count'] = conn.execute("SELECT COUNT(*) as c FROM invoices WHERE status='مكتملة'").fetchone()['c']
    stats['return_count']  = conn.execute("SELECT COUNT(*) as c FROM returns").fetchone()['c']
    stats['product_count'] = conn.execute("SELECT COUNT(*) as c FROM products").fetchone()['c']
    low_limit = int(get_setting('low_stock_limit','5'))
    stats['low_stock'] = conn.execute(
        "SELECT COUNT(*) as c FROM products WHERE (qty_received-qty_sold)<? AND (qty_received-qty_sold)>=0",
        (low_limit,)).fetchone()['c']
    warn_days = int(get_setting('absent_days_warn','30'))
    crit_days = int(get_setting('absent_days_crit','90'))
    warn_date = (datetime.date.today()-datetime.timedelta(days=warn_days)).isoformat()
    crit_date = (datetime.date.today()-datetime.timedelta(days=crit_days)).isoformat()
    stats['absent_warn'] = conn.execute(
        "SELECT COUNT(*) as c FROM customers WHERE last_visit<? AND last_visit>=? AND last_visit!=''",
        (warn_date, crit_date)).fetchone()['c']
    stats['absent_crit'] = conn.execute(
        "SELECT COUNT(*) as c FROM customers WHERE last_visit<? AND last_visit!=''",
        (crit_date,)).fetchone()['c']
    recent = conn.execute("SELECT * FROM invoices ORDER BY created_at DESC LIMIT 8").fetchall()
    low_products = conn.execute(
        "SELECT *, (qty_received-qty_sold) as qty_remaining FROM products WHERE (qty_received-qty_sold)<? AND (qty_received-qty_sold)>=0 ORDER BY (qty_received-qty_sold) ASC LIMIT 10",
        (low_limit,)).fetchall()
    conn.close()
    return render_template('dashboard.html', stats=stats, recent=recent,
                           low_products=low_products, company=get_setting('company_name'))

# ── Products ───────────────────────────────────────────────────────────────────
@app.route('/products')
@login_required
def products_page():
    conn = get_db()
    cat_filter = request.args.get('cat','')
    if cat_filter:
        products = conn.execute("SELECT *, (qty_received-qty_sold) as qty_remaining FROM products WHERE category=? ORDER BY name",(cat_filter,)).fetchall()
    else:
        products = conn.execute("SELECT *, (qty_received-qty_sold) as qty_remaining FROM products ORDER BY name").fetchall()
    cats = conn.execute("SELECT DISTINCT category FROM products ORDER BY category").fetchall()
    conn.close()
    return render_template('products.html', products=products, company=get_setting('company_name'),
                           categories=PRODUCT_CATEGORIES, units=PRODUCT_UNITS,
                           cat_filter=cat_filter, existing_cats=[r['category'] for r in cats])

@app.route('/api/products', methods=['GET'])
@login_required
def api_products():
    conn = get_db()
    rows = conn.execute("SELECT *, (qty_received-qty_sold) as qty_remaining FROM products ORDER BY name").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/products', methods=['POST'])
@login_required
def api_add_product():
    d = request.json
    conn = get_db()
    try:
        conn.execute("""INSERT INTO products (barcode,name,category,unit,buy_price,expenses_share,sell_price,qty_received,notes)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (d['barcode'],d['name'],d.get('category','عام'),d.get('unit','قطعة'),
             float(d.get('buy_price',0)),float(d.get('expenses_share',0)),
             float(d.get('sell_price',0)),int(d.get('qty_received',0)),d.get('notes','')))
        conn.commit(); conn.close()
        log_action('إضافة صنف', d['name'])
        return jsonify({'ok':True})
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'ok':False,'error':'الباركود موجود مسبقاً'}), 400

@app.route('/api/products/<int:pid>', methods=['PUT'])
@login_required
def api_update_product(pid):
    d = request.json
    conn = get_db()
    conn.execute("""UPDATE products SET name=?,category=?,unit=?,buy_price=?,expenses_share=?,
        sell_price=?,qty_received=?,notes=? WHERE id=?""",
        (d['name'],d.get('category','عام'),d.get('unit','قطعة'),float(d.get('buy_price',0)),
         float(d.get('expenses_share',0)),float(d.get('sell_price',0)),
         int(d.get('qty_received',0)),d.get('notes',''),pid))
    conn.commit(); conn.close()
    log_action('تعديل صنف', f"ID:{pid} {d['name']}")
    return jsonify({'ok':True})

@app.route('/api/products/<int:pid>', methods=['DELETE'])
@admin_required
def api_delete_product(pid):
    conn = get_db()
    row = conn.execute("SELECT name FROM products WHERE id=?", (pid,)).fetchone()
    conn.execute("DELETE FROM products WHERE id=?", (pid,))
    conn.commit(); conn.close()
    log_action('حذف صنف', row['name'] if row else str(pid))
    return jsonify({'ok':True})

@app.route('/api/barcode/<barcode>')
@login_required
def api_barcode_lookup(barcode):
    conn = get_db()
    row = conn.execute("SELECT *, (qty_received-qty_sold) as qty_remaining FROM products WHERE barcode=?",(barcode,)).fetchone()
    conn.close()
    if row: return jsonify(dict(row))
    return jsonify({'error':'not found'}), 404

# ── Expenses ───────────────────────────────────────────────────────────────────
@app.route('/expenses')
@login_required
def expenses_page():
    conn = get_db()
    expenses = conn.execute("SELECT *, CAST(amount AS REAL)/NULLIF(exchange_rate,0) as amount_usd FROM expenses ORDER BY date DESC").fetchall()
    total = conn.execute("SELECT COALESCE(SUM(CAST(amount AS REAL)/NULLIF(exchange_rate,0)),0) as t FROM expenses").fetchone()['t']
    by_cat = conn.execute("SELECT category, SUM(CAST(amount AS REAL)/NULLIF(exchange_rate,0)) as total FROM expenses GROUP BY category ORDER BY total DESC").fetchall()
    conn.close()
    return render_template('expenses.html', expenses=expenses, total=total,
                           by_cat=by_cat, company=get_setting('company_name'))

@app.route('/api/expenses', methods=['POST'])
@login_required
def api_add_expense():
    d = request.json
    conn = get_db()
    conn.execute("""INSERT INTO expenses (date,description,category,currency,amount,exchange_rate,notes)
        VALUES (?,?,?,?,?,?,?)""",
        (d['date'],d['description'],d.get('category','أخرى'),
         d.get('currency','دولار'),float(d.get('amount',0)),
         float(d.get('exchange_rate',1)),d.get('notes','')))
    conn.commit(); conn.close()
    log_action('إضافة مصروف', f"{d['description']} — {d.get('amount',0)}")
    return jsonify({'ok':True})

@app.route('/api/expenses/<int:eid>', methods=['DELETE'])
@admin_required
def api_delete_expense(eid):
    conn = get_db()
    row = conn.execute("SELECT description FROM expenses WHERE id=?", (eid,)).fetchone()
    conn.execute("DELETE FROM expenses WHERE id=?", (eid,))
    conn.commit(); conn.close()
    log_action('حذف مصروف', row['description'] if row else str(eid))
    return jsonify({'ok':True})

# ── Customers ──────────────────────────────────────────────────────────────────
@app.route('/customers')
@login_required
def customers_page():
    conn = get_db()
    customers = conn.execute("SELECT * FROM customers ORDER BY name").fetchall()
    conn.close()
    return render_template('customers.html', customers=customers,
                           today=datetime.date.today().isoformat(), company=get_setting('company_name'))

@app.route('/api/customers', methods=['POST'])
@login_required
def api_add_customer():
    d = request.json
    conn = get_db()
    conn.execute("INSERT INTO customers (name,phone,city,first_visit,notes) VALUES (?,?,?,?,?)",
        (d['name'],d.get('phone',''),d.get('city',''),
         d.get('first_visit',datetime.date.today().isoformat()),d.get('notes','')))
    conn.commit(); conn.close()
    log_action('إضافة عميل', d['name'])
    return jsonify({'ok':True})

@app.route('/api/customers/<int:cid>', methods=['DELETE'])
@admin_required
def api_delete_customer(cid):
    conn = get_db()
    row = conn.execute("SELECT name FROM customers WHERE id=?", (cid,)).fetchone()
    conn.execute("DELETE FROM customers WHERE id=?", (cid,))
    conn.commit(); conn.close()
    log_action('حذف عميل', row['name'] if row else str(cid))
    return jsonify({'ok':True})

@app.route('/api/customers/search')
@login_required
def api_search_customers():
    q = request.args.get('q','')
    conn = get_db()
    rows = conn.execute("SELECT name FROM customers WHERE name LIKE ? LIMIT 10", (f'%{q}%',)).fetchall()
    conn.close()
    return jsonify([r['name'] for r in rows])

# ── Invoice ────────────────────────────────────────────────────────────────────
@app.route('/invoice')
@login_required
def invoice_page():
    return render_template('invoice.html', company=get_setting('company_name'),
                           inv_number=next_invoice_number(),
                           currency=get_setting('invoice_currency','$'),
                           currency_label=get_setting('invoice_currency_label','دولار'))

@app.route('/api/invoice', methods=['POST'])
@login_required
def api_save_invoice():
    d = request.json
    items = d.get('items', [])
    if not items:
        return jsonify({'ok':False,'error':'لا توجد أصناف'}), 400
    conn = get_db()
    try:
        subtotal  = sum(float(i['qty'])*float(i['unit_price']) for i in items)
        disc_pct  = float(d.get('discount_pct', 0))
        disc_amt  = subtotal * disc_pct
        total     = subtotal - disc_amt
        inv_num   = d.get('invoice_number', next_invoice_number())
        cust_name = d.get('customer_name','').strip()
        currency  = d.get('currency','$')
        today     = datetime.date.today().isoformat()
        conn.execute("""INSERT INTO invoices
            (invoice_number,customer_name,date,subtotal,discount_pct,discount_reason,discount_amount,total,currency,status,created_by)
            VALUES (?,?,?,?,?,?,?,?,?,'مكتملة',?)""",
            (inv_num, cust_name, today, subtotal, disc_pct,
             d.get('discount_reason','بدون خصم'), disc_amt, total, currency, current_user()))
        inv_id = conn.execute("SELECT last_insert_rowid() as id").fetchone()['id']
        for item in items:
            bc = item['barcode']; qty = int(item['qty']); price = float(item['unit_price'])
            conn.execute("INSERT INTO invoice_items (invoice_id,barcode,product_name,qty,unit_price,line_total) VALUES (?,?,?,?,?,?)",
                         (inv_id, bc, item.get('name',''), qty, price, qty*price))
            conn.execute("UPDATE products SET qty_sold=qty_sold+? WHERE barcode=?", (qty, bc))
        if cust_name:
            exists = conn.execute("SELECT id FROM customers WHERE name=?", (cust_name,)).fetchone()
            if exists:
                conn.execute("UPDATE customers SET last_visit=?,total_purchases=total_purchases+?,invoice_count=invoice_count+1 WHERE name=?",
                             (today, total, cust_name))
            else:
                conn.execute("INSERT INTO customers (name,first_visit,last_visit,total_purchases,invoice_count) VALUES (?,?,?,?,1)",
                             (cust_name, today, today, total))
        conn.commit(); conn.close()
        log_action('إصدار فاتورة', f"{inv_num} — {currency}{total:.2f} — {cust_name or 'نقدي'}")
        return jsonify({'ok':True,'invoice_id':inv_id,'total':total,'invoice_number':inv_num})
    except Exception as e:
        conn.close()
        return jsonify({'ok':False,'error':str(e)}), 500

@app.route('/invoice/print/<int:inv_id>')
@login_required
def print_invoice(inv_id):
    conn = get_db()
    inv   = conn.execute("SELECT * FROM invoices WHERE id=?", (inv_id,)).fetchone()
    items = conn.execute("SELECT * FROM invoice_items WHERE invoice_id=?", (inv_id,)).fetchall()
    conn.close()
    if not inv: return "فاتورة غير موجودة", 404
    return render_template('print_invoice.html', inv=inv, items=items,
                           company=get_setting('company_name'),
                           address=get_setting('company_address'),
                           phone=get_setting('company_phone'),
                           currency=inv['currency'] or get_setting('invoice_currency','$'))

@app.route('/invoices')
@login_required
def invoices_page():
    conn = get_db()
    invoices = conn.execute("SELECT * FROM invoices ORDER BY created_at DESC").fetchall()
    conn.close()
    return render_template('invoices.html', invoices=invoices, company=get_setting('company_name'))

# ── Returns ────────────────────────────────────────────────────────────────────
@app.route('/api/invoice/<int:inv_id>/items')
@login_required
def api_invoice_items(inv_id):
    conn = get_db()
    inv   = conn.execute("SELECT * FROM invoices WHERE id=?", (inv_id,)).fetchone()
    items = conn.execute("SELECT * FROM invoice_items WHERE invoice_id=?", (inv_id,)).fetchall()
    returned = conn.execute("""SELECT ri.invoice_item_id, COALESCE(SUM(ri.qty_returned),0) as already_returned
        FROM return_items ri JOIN returns r ON r.id=ri.return_id WHERE r.invoice_id=?
        GROUP BY ri.invoice_item_id""", (inv_id,)).fetchall()
    ret_map = {r['invoice_item_id']: r['already_returned'] for r in returned}
    items_out = []
    for it in items:
        d = dict(it)
        d['qty_returned_so_far'] = ret_map.get(it['id'], 0)
        d['qty_returnable'] = it['qty'] - d['qty_returned_so_far']
        items_out.append(d)
    conn.close()
    if not inv: return jsonify({'ok':False,'error':'فاتورة غير موجودة'}), 404
    return jsonify({'ok':True,'invoice':dict(inv),'items':items_out})

@app.route('/api/return', methods=['POST'])
@login_required
def api_save_return():
    d = request.json
    inv_id = d.get('invoice_id')
    items  = d.get('items', [])
    reason = d.get('reason','')
    if not items:
        return jsonify({'ok':False,'error':'لا توجد أصناف للإرجاع'}), 400
    conn = get_db()
    try:
        inv = conn.execute("SELECT * FROM invoices WHERE id=?", (inv_id,)).fetchone()
        if not inv:
            conn.close()
            return jsonify({'ok':False,'error':'الفاتورة غير موجودة'}), 404
        ret_num  = next_return_number()
        today    = datetime.date.today().isoformat()
        currency = inv['currency'] or '$'
        total_ret = sum(float(i['qty_returned'])*float(i['unit_price']) for i in items)
        conn.execute("""INSERT INTO returns (return_number,invoice_id,invoice_number,date,reason,total_returned,currency,created_by)
            VALUES (?,?,?,?,?,?,?,?)""",
            (ret_num, inv_id, inv['invoice_number'], today, reason, total_ret, currency, current_user()))
        ret_id = conn.execute("SELECT last_insert_rowid() as id").fetchone()['id']
        for it in items:
            qty_ret = int(it['qty_returned'])
            if qty_ret <= 0: continue
            conn.execute("""INSERT INTO return_items (return_id,invoice_item_id,barcode,product_name,qty_returned,unit_price,line_total)
                VALUES (?,?,?,?,?,?,?)""",
                (ret_id, it['invoice_item_id'], it['barcode'], it['product_name'],
                 qty_ret, float(it['unit_price']), qty_ret*float(it['unit_price'])))
            conn.execute("UPDATE products SET qty_sold=MAX(0,qty_sold-?) WHERE barcode=?", (qty_ret, it['barcode']))
        if inv['customer_name']:
            conn.execute("UPDATE customers SET total_purchases=MAX(0,total_purchases-?) WHERE name=?",
                         (total_ret, inv['customer_name']))
        conn.commit(); conn.close()
        log_action('إرجاع بضاعة', f"{ret_num} من {inv['invoice_number']} — {currency}{total_ret:.2f}")
        return jsonify({'ok':True,'return_id':ret_id,'return_number':ret_num,'total_returned':total_ret})
    except Exception as e:
        conn.close()
        return jsonify({'ok':False,'error':str(e)}), 500

@app.route('/returns')
@login_required
def returns_page():
    conn = get_db()
    returns = conn.execute("""SELECT r.*, i.customer_name FROM returns r
        LEFT JOIN invoices i ON i.id=r.invoice_id ORDER BY r.created_at DESC""").fetchall()
    conn.close()
    return render_template('returns.html', returns=returns, company=get_setting('company_name'))

@app.route('/return/print/<int:ret_id>')
@login_required
def print_return(ret_id):
    conn = get_db()
    ret   = conn.execute("SELECT r.*,i.customer_name FROM returns r LEFT JOIN invoices i ON i.id=r.invoice_id WHERE r.id=?", (ret_id,)).fetchone()
    items = conn.execute("SELECT * FROM return_items WHERE return_id=?", (ret_id,)).fetchall()
    conn.close()
    if not ret: return "إيصال غير موجود", 404
    return render_template('print_return.html', ret=ret, items=items,
                           company=get_setting('company_name'),
                           address=get_setting('company_address'),
                           phone=get_setting('company_phone'),
                           currency=ret['currency'] or '$')

# ── Reports ────────────────────────────────────────────────────────────────────
@app.route('/reports')
@login_required
def reports_page():
    conn = get_db()
    monthly = conn.execute("""SELECT strftime('%Y-%m', date) as month, SUM(total) as total, COUNT(*) as cnt
        FROM invoices WHERE status='مكتملة' GROUP BY month ORDER BY month DESC LIMIT 12""").fetchall()
    top_prod = conn.execute("""SELECT product_name, SUM(qty) as total_qty, SUM(line_total) as revenue
        FROM invoice_items GROUP BY product_name ORDER BY revenue DESC LIMIT 10""").fetchall()
    exp_cat = conn.execute("""SELECT category, SUM(CAST(amount AS REAL)/NULLIF(exchange_rate,0)) as total
        FROM expenses GROUP BY category ORDER BY total DESC""").fetchall()
    cat_sales = conn.execute("""SELECT p.category, SUM(ii.line_total) as revenue
        FROM invoice_items ii LEFT JOIN products p ON p.barcode=ii.barcode
        GROUP BY p.category ORDER BY revenue DESC""").fetchall()
    total_sales = conn.execute("SELECT COALESCE(SUM(total),0) as s FROM invoices WHERE status='مكتملة'").fetchone()['s']
    total_ret   = conn.execute("SELECT COALESCE(SUM(total_returned),0) as s FROM returns").fetchone()['s']
    total_exp   = conn.execute("SELECT COALESCE(SUM(CAST(amount AS REAL)/NULLIF(exchange_rate,0)),0) as s FROM expenses").fetchone()['s']
    conn.close()
    return render_template('reports.html', monthly=monthly, top_prod=top_prod,
                           exp_cat=exp_cat, cat_sales=cat_sales,
                           total_sales=total_sales, total_ret=total_ret, total_exp=total_exp,
                           company=get_setting('company_name'))

# ── Settings ───────────────────────────────────────────────────────────────────
@app.route('/settings', methods=['GET','POST'])
@admin_required
def settings_page():
    if request.method == 'POST':
        conn = get_db()
        for key in ['company_name','company_address','company_phone',
                    'low_stock_limit','absent_days_warn','absent_days_crit',
                    'invoice_currency','invoice_currency_label',
                    'backup_path','backup_interval_hours']:
            val = request.form.get(key,'')
            conn.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key,val))
        conn.commit(); conn.close()
        log_action('تعديل الإعدادات')
        return jsonify({'ok':True})
    conn = get_db()
    rows = conn.execute("SELECT * FROM settings").fetchall()
    conn.close()
    cfg = {r['key']:r['value'] for r in rows}
    return render_template('settings.html', cfg=cfg, company=cfg.get('company_name',''))

# ── User management (admin only) ───────────────────────────────────────────────
@app.route('/users')
@admin_required
def users_page():
    conn = get_db()
    users = conn.execute("SELECT * FROM users ORDER BY created_at").fetchall()
    conn.close()
    return render_template('users.html', users=users, company=get_setting('company_name'))

@app.route('/api/users', methods=['POST'])
@admin_required
def api_add_user():
    d = request.json
    username = d.get('username','').strip()
    password = d.get('password','')
    role     = d.get('role','موظف')
    if not username or not password:
        return jsonify({'ok':False,'error':'اسم المستخدم وكلمة المرور مطلوبان'}), 400
    if len(password) < 6:
        return jsonify({'ok':False,'error':'كلمة المرور يجب أن تكون 6 أحرف على الأقل'}), 400
    conn = get_db()
    try:
        conn.execute("INSERT INTO users (username,password_hash,role) VALUES (?,?,?)",
                     (username, hash_pw(password), role))
        conn.commit(); conn.close()
        log_action('إضافة مستخدم', f"{username} — {role}")
        return jsonify({'ok':True})
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'ok':False,'error':'اسم المستخدم موجود مسبقاً'}), 400

@app.route('/api/users/<int:uid>/password', methods=['PUT'])
@admin_required
def api_change_password(uid):
    d = request.json
    new_pw = d.get('password','')
    if len(new_pw) < 6:
        return jsonify({'ok':False,'error':'كلمة المرور يجب أن تكون 6 أحرف على الأقل'}), 400
    conn = get_db()
    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(new_pw), uid))
    conn.commit(); conn.close()
    log_action('تغيير كلمة مرور', f"UserID:{uid}")
    return jsonify({'ok':True})

@app.route('/api/users/<int:uid>/toggle', methods=['PUT'])
@admin_required
def api_toggle_user(uid):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not user:
        conn.close()
        return jsonify({'ok':False,'error':'مستخدم غير موجود'}), 404
    if user['username'] == 'admin':
        conn.close()
        return jsonify({'ok':False,'error':'لا يمكن تعطيل حساب admin'}), 400
    new_active = 0 if user['active'] else 1
    conn.execute("UPDATE users SET active=? WHERE id=?", (new_active, uid))
    conn.commit(); conn.close()
    status = 'تفعيل' if new_active else 'تعطيل'
    log_action(f'{status} مستخدم', user['username'])
    return jsonify({'ok':True,'active':new_active})

@app.route('/api/users/<int:uid>', methods=['DELETE'])
@admin_required
def api_delete_user(uid):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not user:
        conn.close()
        return jsonify({'ok':False,'error':'مستخدم غير موجود'}), 404
    if user['username'] == 'admin':
        conn.close()
        return jsonify({'ok':False,'error':'لا يمكن حذف حساب admin'}), 400
    conn.execute("DELETE FROM users WHERE id=?", (uid,))
    conn.commit(); conn.close()
    log_action('حذف مستخدم', user['username'])
    return jsonify({'ok':True})

# ── Change own password ────────────────────────────────────────────────────────
@app.route('/api/change-my-password', methods=['POST'])
@login_required
def api_change_my_password():
    d = request.json
    old_pw = d.get('old_password','')
    new_pw = d.get('new_password','')
    if len(new_pw) < 6:
        return jsonify({'ok':False,'error':'كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل'}), 400
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username=?", (current_user(),)).fetchone()
    if not user or user['password_hash'] != hash_pw(old_pw):
        conn.close()
        return jsonify({'ok':False,'error':'كلمة المرور القديمة غير صحيحة'}), 400
    conn.execute("UPDATE users SET password_hash=? WHERE username=?", (hash_pw(new_pw), current_user()))
    conn.commit(); conn.close()
    log_action('تغيير كلمة مروره الشخصية')
    return jsonify({'ok':True})

# ── Audit log (admin only) ─────────────────────────────────────────────────────
@app.route('/audit')
@admin_required
def audit_page():
    conn = get_db()
    logs = conn.execute("SELECT * FROM audit_log ORDER BY ts DESC LIMIT 300").fetchall()
    conn.close()
    return render_template('audit.html', logs=logs, company=get_setting('company_name'))

# ── Backup ─────────────────────────────────────────────────────────────────────
def do_backup(manual=False):
    backup_path = get_setting('backup_path', '').strip()
    if not backup_path:
        return False, 'لم يتم تحديد مسار النسخ الاحتياطي في الإعدادات'
    try:
        os.makedirs(backup_path, exist_ok=True)
        now = datetime.datetime.now().strftime('%Y-%m-%d_%H-%M')
        prefix = 'manual' if manual else 'auto'
        dest = os.path.join(backup_path, f'erp_backup_{prefix}_{now}.db')
        shutil.copy2(DB_PATH, dest)
        backups = sorted([
            f for f in os.listdir(backup_path)
            if f.startswith('erp_backup_') and f.endswith('.db')
        ])
        for old in backups[:-30]:
            try: os.remove(os.path.join(backup_path, old))
            except: pass
        log_action('نسخ احتياطي', f"{'يدوي' if manual else 'تلقائي'} → {dest}")
        return True, dest
    except Exception as e:
        return False, str(e)

@app.route('/api/backup', methods=['POST'])
@admin_required
def api_manual_backup():
    ok, msg = do_backup(manual=True)
    if ok:
        return jsonify({'ok': True, 'path': msg})
    return jsonify({'ok': False, 'error': msg}), 400

@app.route('/api/backup/list')
@admin_required
def api_backup_list():
    backup_path = get_setting('backup_path', '').strip()
    if not backup_path or not os.path.isdir(backup_path):
        return jsonify({'files': []})
    files = sorted([
        f for f in os.listdir(backup_path)
        if f.startswith('erp_backup_') and f.endswith('.db')
    ], reverse=True)
    return jsonify({'files': files[:10], 'path': backup_path})

def auto_backup_loop():
    while True:
        try:
            hours = float(get_setting('backup_interval_hours', '6') or 6)
            if hours <= 0: hours = 6
        except:
            hours = 6
        time.sleep(hours * 3600)
        if get_setting('backup_path', '').strip():
            do_backup(manual=False)

if __name__ == '__main__':
    PORT = int(os.environ.get('PORT', 5000))
    import socket
    hostname = socket.gethostname()
    try: local_ip = socket.gethostbyname(hostname)
    except: local_ip = '127.0.0.1'
    print("\n" + "="*55)
    print("  ✅ نظام ERP يعمل الآن!")
    print(f"  💻 على هذا الجهاز:   http://localhost:{PORT}")
    print(f"  📱 على الهاتف (Wi-Fi): http://{local_ip}:{PORT}")
    print(f"\n  🔐 الدخول الافتراضي:")
    print(f"     اسم المستخدم: admin")
    print(f"     كلمة المرور:  admin123")
    print(f"  ⚠️  غيّر كلمة المرور فور الدخول!")
    print("="*55 + "\n")
    t = threading.Thread(target=auto_backup_loop, daemon=True)
    t.start()
    app.run(host='0.0.0.0', port=PORT, debug=False)
