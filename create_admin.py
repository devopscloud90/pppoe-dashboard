import getpass
import os
import sys

from dotenv import load_dotenv
from flask import Flask
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash

load_dotenv()
app = Flask(__name__)
app.config.update(
    MYSQL_HOST=os.getenv('DB_HOST', '127.0.0.1'),
    MYSQL_PORT=int(os.getenv('DB_PORT', '3306')),
    MYSQL_USER=os.getenv('DB_USER', 'radius_dashboard'),
    MYSQL_PASSWORD=os.getenv('DB_PASSWORD', ''),
    MYSQL_DB=os.getenv('DB_NAME', 'radius'),
    MYSQL_CURSORCLASS='DictCursor',
)
db = MySQL(app)

username = input('Admin username: ').strip()
password = getpass.getpass('Admin password (12+ chars): ')
if not username or len(username) > 64 or len(password) < 12:
    sys.exit('Invalid username/password')
if getpass.getpass('Confirm password: ') != password:
    sys.exit('Passwords do not match')

with app.app_context():
    cur = db.connection.cursor()
    try:
        cur.execute(
            "INSERT INTO dashboard_users(username,password_hash,role,enabled) VALUES(%s,%s,'admin',1) "
            "ON DUPLICATE KEY UPDATE password_hash=VALUES(password_hash), role='admin', enabled=1",
            (username, generate_password_hash(password)),
        )
        db.connection.commit()
    finally:
        cur.close()
print('Admin account created/updated.')
