from flask import Flask, render_template, request, redirect, session
import sqlite3
import bcrypt
from flask_wtf import CSRFProtect
import pyotp
import random

app = Flask(__name__)
app.secret_key = "supersecretkey"

#  Enable CSRF
csrf = CSRFProtect(app)

#  Login attempt tracker
login_attempts = {}


#  Initialize DB
def init_db():
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT UNIQUE,
                  password BLOB)''')   # BLOB for bcrypt
    conn.commit()
    conn.close()

init_db()

# ---------------- REGISTER ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # 🔐 Hash password
        hashed_pw = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        try:
            c.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                      (username, hashed_pw))
            conn.commit()
        except:
            return "User already exists"
        finally:
            conn.close()

        return redirect('/login')

    return render_template("register.html")

# ---------------- LOGIN ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # 🔐 Attempt limiter
        if username not in login_attempts:
            login_attempts[username] = 0

        if login_attempts[username] >= 2:
            return render_template("login.html",error= "Account locked. Try later.")

        # 🔍 Fetch user
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute("SELECT password FROM users WHERE username = ?", (username,))
        result = c.fetchone()
        conn.close()

        if result:
            stored_password = result[0]

            if isinstance(stored_password, str):
                stored_password = stored_password.encode()

            if bcrypt.checkpw(password.encode(), stored_password):
                login_attempts[username] = 0
                 # 🔐 Generate OTP
                otp = str(random.randint(100000, 999999))
                # Store temporarily
                session['otp'] = otp
                session['temp_user'] = username
                print("OTP:", otp)  # shows in terminal
                return redirect('/otp')

        login_attempts[username] += 1
        return render_template("login.html", error="Invalid username or password")

    return render_template("login.html")

#-----------------Otp-------------
@app.route('/otp', methods=['GET', 'POST'])
def otp():
    if request.method == 'POST':
        user_otp = request.form['otp']

        if user_otp == session.get('otp'):
            session['user'] = session.get('temp_user')
            return redirect('/dashboard')
        else:
            return render_template("otp.html", error="Invalid OTP")

    return render_template("otp.html")

#-----------------ForgetPassword-------------
@app.route('/forgot', methods=['GET', 'POST'])
def forgot():
    if request.method == 'POST':
        username = request.form['username']
        new_password = request.form['password']

        import bcrypt

        hashed_pw = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt())

        conn = sqlite3.connect('users.db')
        c = conn.cursor()

        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = c.fetchone()

        if user:
            c.execute("UPDATE users SET password = ? WHERE username = ?",
                      (hashed_pw, username))
            conn.commit()
            conn.close()
            return redirect('/login')
        else:
            conn.close()
            return render_template("forgot.html", error="User not found")

    return render_template("forgot.html")

# ---------------- DASHBOARD ----------------
@app.route('/dashboard')
def dashboard():
    if 'user' in session:
        return render_template("dashboard.html", username=session['user'])
    return redirect('/login')

# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect('/login')

if __name__ == '__main__':
    app.run(debug=True)