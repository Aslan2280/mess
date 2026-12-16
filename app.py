#!/usr/bin/env python3
"""
Telegram-like Messenger Backend
Full-featured messaging application with Flask backend
Optimized for serverless deployment (Vercel/AWS Lambda)
"""

import os
import sys
import json
import time
import sqlite3
import hashlib
import secrets
import logging
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from threading import Lock
from queue import Queue, Empty

from flask import (
    Flask, request, jsonify, send_from_directory, 
    session, redirect, url_for, Response, g
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask_cors import CORS
import bcrypt

# ==================== CONFIGURATION ====================

class Config:
    """Application configuration"""
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
    # Use /tmp for serverless environments (Vercel, AWS Lambda)
    BASE_DIR = '/tmp' if os.environ.get('VERCEL') or os.environ.get('AWS_LAMBDA_FUNCTION_NAME') else 'data'
    DATABASE = os.path.join(BASE_DIR, 'messenger.db')
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50MB max file size
    ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'mp4', 'webm', 
                         'mp3', 'wav', 'ogg', 'pdf', 'doc', 'docx', 'txt', 'zip'}
    SESSION_PERMANENT = True
    PERMANENT_SESSION_LIFETIME = timedelta(days=30)

# ==================== APP INITIALIZATION ====================

app = Flask(__name__)
app.config.from_object(Config)
CORS(app, supports_credentials=True)

# Ensure directories exist - use /tmp for serverless
try:
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(os.path.dirname(Config.DATABASE), exist_ok=True)
except OSError as e:
    # Fallback to /tmp if data directory is read-only
    if e.errno == 30:  # Read-only file system
        Config.BASE_DIR = '/tmp'
        Config.DATABASE = os.path.join(Config.BASE_DIR, 'messenger.db')
        Config.UPLOAD_FOLDER = os.path.join(Config.BASE_DIR, 'uploads')
        os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(os.path.dirname(Config.DATABASE), exist_ok=True)

# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# WebSocket clients storage (simple in-memory for SSE)
connected_clients = {}
clients_lock = Lock()

# ==================== DATABASE FUNCTIONS ====================

def get_db():
    """Get database connection for current request"""
    if 'db' not in g:
        g.db = sqlite3.connect(Config.DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(exception):
    """Close database connection"""
    db = g.pop('db', None)
    if db is not None:
        db.close()

def init_db():
    """Initialize database with schema and test data"""
    db = sqlite3.connect(Config.DATABASE)
    cursor = db.cursor()
    
    # Create tables
    cursor.executescript('''
        -- Users table
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            avatar TEXT DEFAULT NULL,
            bio TEXT DEFAULT '',
            status TEXT DEFAULT 'offline',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_admin BOOLEAN DEFAULT 0,
            is_banned BOOLEAN DEFAULT 0,
            two_factor_enabled BOOLEAN DEFAULT 0,
            two_factor_secret TEXT DEFAULT NULL
        );
        
        -- Chats table
        CREATE TABLE IF NOT EXISTS chats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL CHECK(type IN ('personal', 'group', 'channel')),
            name TEXT,
            avatar TEXT DEFAULT NULL,
            creator_id INTEGER NOT NULL,
            description TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_archived BOOLEAN DEFAULT 0,
            FOREIGN KEY (creator_id) REFERENCES users(id) ON DELETE CASCADE
        );
        
        -- Chat members table
        CREATE TABLE IF NOT EXISTS chat_members (
            chat_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member')),
            joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (chat_id, user_id),
            FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        
        -- Messages table
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            content TEXT,
            message_type TEXT NOT NULL DEFAULT 'text' CHECK(message_type IN ('text', 'image', 'video', 'audio', 'file', 'voice')),
            file_path TEXT DEFAULT NULL,
            reply_to INTEGER DEFAULT NULL,
            forwarded_from INTEGER DEFAULT NULL,
            is_edited BOOLEAN DEFAULT 0,
            is_deleted BOOLEAN DEFAULT 0,
            deleted_for_user INTEGER DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (chat_id) REFERENCES chats(id) ON DELETE CASCADE,
            FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (reply_to) REFERENCES messages(id) ON DELETE SET NULL,
            FOREIGN KEY (forwarded_from) REFERENCES messages(id) ON DELETE SET NULL
        );
        
        -- Message status table
        CREATE TABLE IF NOT EXISTS message_status (
            message_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'sent' CHECK(status IN ('sent', 'delivered', 'read')),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (message_id, user_id),
            FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        
        -- Blocked users table
        CREATE TABLE IF NOT EXISTS blocked_users (
            user_id INTEGER NOT NULL,
            blocked_user_id INTEGER NOT NULL,
            blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (user_id, blocked_user_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (blocked_user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        
        -- Admin logs table
        CREATE TABLE IF NOT EXISTS admin_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            details TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (admin_id) REFERENCES users(id) ON DELETE CASCADE
        );
        
        -- User settings table
        CREATE TABLE IF NOT EXISTS user_settings (
            user_id INTEGER PRIMARY KEY,
            theme TEXT DEFAULT 'light',
            notifications_enabled BOOLEAN DEFAULT 1,
            sound_enabled BOOLEAN DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        
        -- Stickers table
        CREATE TABLE IF NOT EXISTS stickers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            emoji TEXT NOT NULL,
            image_path TEXT NOT NULL
        );
        
        -- Create indexes for performance
        CREATE INDEX IF NOT EXISTS idx_messages_chat_id ON messages(chat_id);
        CREATE INDEX IF NOT EXISTS idx_messages_sender_id ON messages(sender_id);
        CREATE INDEX IF NOT EXISTS idx_messages_created_at ON messages(created_at);
        CREATE INDEX IF NOT EXISTS idx_chat_members_user_id ON chat_members(user_id);
        CREATE INDEX IF NOT EXISTS idx_message_status_user_id ON message_status(user_id);
        CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
    ''')
    
    # Insert default stickers
    default_stickers = [
        ('smile', '😊', '/static/stickers/smile.png'),
        ('heart', '❤️', '/static/stickers/heart.png'),
        ('thumbs_up', '👍', '/static/stickers/thumbs_up.png'),
        ('laugh', '😂', '/static/stickers/laugh.png'),
        ('sad', '😢', '/static/stickers/sad.png'),
    ]
    
    for sticker in default_stickers:
        cursor.execute(
            'INSERT OR IGNORE INTO stickers (name, emoji, image_path) VALUES (?, ?, ?)',
            sticker
        )
    
    # Create test data if no users exist
    cursor.execute('SELECT COUNT(*) FROM users')
    if cursor.fetchone()[0] == 0:
        # Create admin user
        admin_password = bcrypt.hashpw('admin123'.encode('utf-8'), bcrypt.gensalt())
        cursor.execute('''
            INSERT INTO users (username, email, password_hash, bio, is_admin, status)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', ('admin', 'admin@messenger.com', admin_password.decode('utf-8'), 
              'System Administrator', 1, 'online'))
        
        # Create test users
        test_users = [
            ('alice', 'alice@test.com', 'password123', 'Hello! I\'m Alice 👋'),
            ('bob', 'bob@test.com', 'password123', 'Bob here, nice to meet you!'),
            ('charlie', 'charlie@test.com', 'password123', 'Charlie | Developer'),
        ]
        
        for username, email, password, bio in test_users:
            pwd_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, bio, status)
                VALUES (?, ?, ?, ?, ?)
            ''', (username, email, pwd_hash.decode('utf-8'), bio, 'online'))
        
        # Create test chats
        cursor.execute('SELECT id FROM users WHERE username = ?', ('admin',))
        admin_id = cursor.fetchone()[0]
        
        cursor.execute('SELECT id FROM users WHERE username = ?', ('alice',))
        alice_id = cursor.fetchone()[0]
        
        cursor.execute('SELECT id FROM users WHERE username = ?', ('bob',))
        bob_id = cursor.fetchone()[0]
        
        # Personal chat between admin and alice
        cursor.execute('''
            INSERT INTO chats (type, name, creator_id)
            VALUES ('personal', NULL, ?)
        ''', (admin_id,))
        chat_id = cursor.lastrowid
        
        cursor.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                      (chat_id, admin_id, 'owner'))
        cursor.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                      (chat_id, alice_id, 'member'))
        
        # Group chat
        cursor.execute('''
            INSERT INTO chats (type, name, description, creator_id)
            VALUES ('group', ?, ?, ?)
        ''', ('Test Group', 'A test group chat', admin_id))
        group_id = cursor.lastrowid
        
        cursor.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                      (group_id, admin_id, 'owner'))
        cursor.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                      (group_id, alice_id, 'member'))
        cursor.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                      (group_id, bob_id, 'member'))
        
        # Test messages
        cursor.execute('''
            INSERT INTO messages (chat_id, sender_id, content, message_type)
            VALUES (?, ?, ?, ?)
        ''', (chat_id, admin_id, 'Welcome to the messenger! 🎉', 'text'))
        
        msg_id = cursor.lastrowid
        cursor.execute('INSERT INTO message_status (message_id, user_id, status) VALUES (?, ?, ?)',
                      (msg_id, admin_id, 'read'))
        cursor.execute('INSERT INTO message_status (message_id, user_id, status) VALUES (?, ?, ?)',
                      (msg_id, alice_id, 'delivered'))
        
        cursor.execute('''
            INSERT INTO messages (chat_id, sender_id, content, message_type)
            VALUES (?, ?, ?, ?)
        ''', (chat_id, alice_id, 'Thanks! This looks great 😊', 'text'))
        
        msg_id = cursor.lastrowid
        cursor.execute('INSERT INTO message_status (message_id, user_id, status) VALUES (?, ?, ?)',
                      (msg_id, admin_id, 'delivered'))
        cursor.execute('INSERT INTO message_status (message_id, user_id, status) VALUES (?, ?, ?)',
                      (msg_id, alice_id, 'read'))
        
        # Create user settings
        cursor.execute('SELECT id FROM users')
        all_users = cursor.fetchall()
        for user in all_users:
            cursor.execute('''
                INSERT OR IGNORE INTO user_settings (user_id, theme, notifications_enabled, sound_enabled)
                VALUES (?, ?, ?, ?)
            ''', (user['id'], 'light', 1, 1))
    
    db.commit()
    db.close()
    logger.info("Database initialized successfully")

# ==================== HELPER FUNCTIONS ====================

def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in Config.ALLOWED_EXTENSIONS

def login_required(f):
    """Decorator to require authentication"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    """Decorator to require admin privileges"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        
        db = get_db()
        user = db.execute('SELECT is_admin FROM users WHERE id = ?', 
                         (session['user_id'],)).fetchone()
        
        if not user or not user['is_admin']:
            return jsonify({'error': 'Admin privileges required'}), 403
        
        return f(*args, **kwargs)
    return decorated_function

def log_admin_action(admin_id, action, details=None):
    """Log admin actions"""
    db = get_db()
    db.execute('''
        INSERT INTO admin_logs (admin_id, action, details)
        VALUES (?, ?, ?)
    ''', (admin_id, action, details))
    db.commit()

def notify_chat_members(chat_id, message_data, exclude_user_id=None):
    """Notify all members of a chat about new message via SSE"""
    db = get_db()
    members = db.execute('''
        SELECT user_id FROM chat_members WHERE chat_id = ?
    ''', (chat_id,)).fetchall()
    
    notification = {
        'type': 'new_message',
        'chat_id': chat_id,
        'message': message_data,
        'timestamp': datetime.now().isoformat()
    }
    
    with clients_lock:
        for member in members:
            user_id = member['user_id']
            if user_id != exclude_user_id and user_id in connected_clients:
                try:
                    connected_clients[user_id].put(notification)
                except Exception as e:
                    logger.error(f"Error notifying user {user_id}: {e}")

def broadcast_user_status(user_id, status):
    """Broadcast user online/offline status"""
    notification = {
        'type': 'user_status',
        'user_id': user_id,
        'status': status,
        'timestamp': datetime.now().isoformat()
    }
    
    with clients_lock:
        for uid, queue in connected_clients.items():
            if uid != user_id:
                try:
                    queue.put(notification)
                except Exception as e:
                    logger.error(f"Error broadcasting status: {e}")

# ==================== AUTHENTICATION ROUTES ====================

@app.route('/api/auth/register', methods=['POST'])
def register():
    """Register new user"""
    try:
        data = request.get_json()
        
        # Validate input
        required_fields = ['username', 'email', 'password']
        for field in required_fields:
            if field not in data or not data[field]:
                return jsonify({'error': f'{field} is required'}), 400
        
        username = data['username'].strip().lower()
        email = data['email'].strip().lower()
        password = data['password']
        bio = data.get('bio', '')
        
        # Validate username
        if len(username) < 3 or len(username) > 30:
            return jsonify({'error': 'Username must be 3-30 characters'}), 400
        
        if not username.isalnum() and '_' not in username:
            return jsonify({'error': 'Username can only contain letters, numbers, and underscores'}), 400
        
        # Validate email
        if '@' not in email or '.' not in email:
            return jsonify({'error': 'Invalid email address'}), 400
        
        # Validate password
        if len(password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters'}), 400
        
        db = get_db()
        
        # Check if username or email already exists
        existing = db.execute(
            'SELECT id FROM users WHERE username = ? OR email = ?',
            (username, email)
        ).fetchone()
        
        if existing:
            return jsonify({'error': 'Username or email already exists'}), 409
        
        # Hash password
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        
        # Handle avatar upload
        avatar_path = None
        if 'avatar' in request.files:
            file = request.files['avatar']
            if file and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                ext = filename.rsplit('.', 1)[1].lower()
                avatar_filename = f"avatar_{int(time.time())}_{secrets.token_hex(8)}.{ext}"
                file.save(os.path.join(Config.UPLOAD_FOLDER, avatar_filename))
                avatar_path = f"/uploads/{avatar_filename}"
        
        # Create user
        cursor = db.execute('''
            INSERT INTO users (username, email, password_hash, avatar, bio, status)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (username, email, password_hash, avatar_path, bio, 'offline'))
        
        user_id = cursor.lastrowid
        
        # Create default settings
        db.execute('''
            INSERT INTO user_settings (user_id, theme, notifications_enabled, sound_enabled)
            VALUES (?, ?, ?, ?)
        ''', (user_id, 'light', 1, 1))
        
        db.commit()
        
        logger.info(f"New user registered: {username} (ID: {user_id})")
        
        return jsonify({
            'message': 'Registration successful',
            'user_id': user_id,
            'username': username
        }), 201
        
    except Exception as e:
        logger.error(f"Registration error: {e}")
        return jsonify({'error': 'Registration failed'}), 500

@app.route('/api/auth/login', methods=['POST'])
def login():
    """Login user"""
    try:
        data = request.get_json()
        
        if 'username' not in data or 'password' not in data:
            return jsonify({'error': 'Username and password are required'}), 400
        
        username = data['username'].strip().lower()
        password = data['password']
        
        db = get_db()
        user = db.execute('''
            SELECT id, username, email, password_hash, avatar, bio, status, is_admin, is_banned
            FROM users WHERE username = ?
        ''', (username,)).fetchone()
        
        if not user:
            return jsonify({'error': 'Invalid credentials'}), 401
        
        if user['is_banned']:
            return jsonify({'error': 'Account is banned'}), 403
        
        # Verify password
        if not bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
            return jsonify({'error': 'Invalid credentials'}), 401
        
        # Update user status
        db.execute('''
            UPDATE users SET status = 'online', last_seen = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (user['id'],))
        db.commit()
        
        # Set session
        session['user_id'] = user['id']
        session['username'] = user['username']
        session.permanent = True
        
        # Broadcast online status
        broadcast_user_status(user['id'], 'online')
        
        logger.info(f"User logged in: {username}")
        
        return jsonify({
            'message': 'Login successful',
            'user': {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'avatar': user['avatar'],
                'bio': user['bio'],
                'status': 'online',
                'is_admin': bool(user['is_admin'])
            }
        })
        
    except Exception as e:
        logger.error(f"Login error: {e}")
        return jsonify({'error': 'Login failed'}), 500

@app.route('/api/auth/logout', methods=['POST'])
@login_required
def logout():
    """Logout user"""
    try:
        user_id = session['user_id']
        
        # Update status
        db = get_db()
        db.execute('''
            UPDATE users SET status = 'offline', last_seen = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (user_id,))
        db.commit()
        
        # Broadcast offline status
        broadcast_user_status(user_id, 'offline')
        
        # Clear session
        session.clear()
        
        logger.info(f"User logged out: ID {user_id}")
        
        return jsonify({'message': 'Logged out successfully'})
        
    except Exception as e:
        logger.error(f"Logout error: {e}")
        return jsonify({'error': 'Logout failed'}), 500

@app.route('/api/auth/me', methods=['GET'])
@login_required
def get_current_user():
    """Get current user info"""
    try:
        db = get_db()
        user = db.execute('''
            SELECT id, username, email, avatar, bio, status, created_at, last_seen, is_admin
            FROM users WHERE id = ?
        ''', (session['user_id'],)).fetchone()
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Get user settings
        settings = db.execute('''
            SELECT theme, notifications_enabled, sound_enabled
            FROM user_settings WHERE user_id = ?
        ''', (user['id'],)).fetchone()
        
        return jsonify({
            'user': dict(user),
            'settings': dict(settings) if settings else None
        })
        
    except Exception as e:
        logger.error(f"Get user error: {e}")
        return jsonify({'error': 'Failed to get user info'}), 500

@app.route('/api/auth/update-profile', methods=['PUT'])
@login_required
def update_profile():
    """Update user profile"""
    try:
        data = request.get_json()
        user_id = session['user_id']
        
        db = get_db()
        
        # Update fields
        if 'bio' in data:
            db.execute('UPDATE users SET bio = ? WHERE id = ?', (data['bio'], user_id))
        
        # Handle avatar upload
        if 'avatar' in request.files:
            file = request.files['avatar']
            if file and allowed_file(file.filename):
                # Delete old avatar
                old_user = db.execute('SELECT avatar FROM users WHERE id = ?', (user_id,)).fetchone()
                if old_user['avatar']:
                    old_path = os.path.join(Config.BASE_DIR, old_user['avatar'].lstrip('/'))
                    if os.path.exists(old_path):
                        os.remove(old_path)
                
                # Save new avatar
                filename = secure_filename(file.filename)
                ext = filename.rsplit('.', 1)[1].lower()
                avatar_filename = f"avatar_{int(time.time())}_{secrets.token_hex(8)}.{ext}"
                file.save(os.path.join(Config.UPLOAD_FOLDER, avatar_filename))
                db.execute('UPDATE users SET avatar = ? WHERE id = ?', 
                          (f"/uploads/{avatar_filename}", user_id))
        
        db.commit()
        
        logger.info(f"Profile updated for user {user_id}")
        
        return jsonify({'message': 'Profile updated successfully'})
        
    except Exception as e:
        logger.error(f"Update profile error: {e}")
        return jsonify({'error': 'Failed to update profile'}), 500

@app.route('/api/auth/settings', methods=['GET'])
@login_required
def get_settings():
    """Get user settings"""
    try:
        db = get_db()
        settings = db.execute('''
            SELECT theme, notifications_enabled, sound_enabled
            FROM user_settings WHERE user_id = ?
        ''', (session['user_id'],)).fetchone()
        
        return jsonify({'settings': dict(settings) if settings else None})
        
    except Exception as e:
        logger.error(f"Get settings error: {e}")
        return jsonify({'error': 'Failed to get settings'}), 500

@app.route('/api/auth/settings', methods=['PUT'])
@login_required
def update_settings():
    """Update user settings"""
    try:
        data = request.get_json()
        user_id = session['user_id']
        
        db = get_db()
        
        updates = []
        values = []
        
        if 'theme' in data:
            updates.append('theme = ?')
            values.append(data['theme'])
        
        if 'notifications_enabled' in data:
            updates.append('notifications_enabled = ?')
            values.append(1 if data['notifications_enabled'] else 0)
        
        if 'sound_enabled' in data:
            updates.append('sound_enabled = ?')
            values.append(1 if data['sound_enabled'] else 0)
        
        if updates:
            values.append(user_id)
            db.execute(f'''
                UPDATE user_settings 
                SET {', '.join(updates)}
                WHERE user_id = ?
            ''', values)
            db.commit()
        
        return jsonify({'message': 'Settings updated successfully'})
        
    except Exception as e:
        logger.error(f"Update settings error: {e}")
        return jsonify({'error': 'Failed to update settings'}), 500

# ==================== USER ROUTES ====================

@app.route('/api/users/search', methods=['GET'])
@login_required
def search_users():
    """Search users by username"""
    try:
        query = request.args.get('q', '').strip()
        
        if not query or len(query) < 2:
            return jsonify({'users': []})
        
        db = get_db()
        users = db.execute('''
            SELECT id, username, avatar, bio, status
            FROM users
            WHERE username LIKE ? AND id != ?
            LIMIT 20
        ''', (f'%{query}%', session['user_id'])).fetchall()
        
        return jsonify({
            'users': [dict(u) for u in users]
        })
        
    except Exception as e:
        logger.error(f"Search users error: {e}")
        return jsonify({'error': 'Search failed'}), 500

@app.route('/api/users/<int:user_id>', methods=['GET'])
@login_required
def get_user(user_id):
    """Get user by ID"""
    try:
        db = get_db()
        user = db.execute('''
            SELECT id, username, avatar, bio, status, created_at, last_seen
            FROM users WHERE id = ?
        ''', (user_id,)).fetchone()
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        return jsonify({'user': dict(user)})
        
    except Exception as e:
        logger.error(f"Get user error: {e}")
        return jsonify({'error': 'Failed to get user'}), 500

@app.route('/api/users/block', methods=['POST'])
@login_required
def block_user():
    """Block a user"""
    try:
        data = request.get_json()
        user_id = session['user_id']
        blocked_user_id = data.get('blocked_user_id')
        
        if not blocked_user_id:
            return jsonify({'error': 'User ID is required'}), 400
        
        db = get_db()
        db.execute('''
            INSERT OR IGNORE INTO blocked_users (user_id, blocked_user_id)
            VALUES (?, ?)
        ''', (user_id, blocked_user_id))
        db.commit()
        
        return jsonify({'message': 'User blocked successfully'})
        
    except Exception as e:
        logger.error(f"Block user error: {e}")
        return jsonify({'error': 'Failed to block user'}), 500

@app.route('/api/users/unblock', methods=['POST'])
@login_required
def unblock_user():
    """Unblock a user"""
    try:
        data = request.get_json()
        user_id = session['user_id']
        blocked_user_id = data.get('blocked_user_id')
        
        if not blocked_user_id:
            return jsonify({'error': 'User ID is required'}), 400
        
        db = get_db()
        db.execute('''
            DELETE FROM blocked_users 
            WHERE user_id = ? AND blocked_user_id = ?
        ''', (user_id, blocked_user_id))
        db.commit()
        
        return jsonify({'message': 'User unblocked successfully'})
        
    except Exception as e:
        logger.error(f"Unblock user error: {e}")
        return jsonify({'error': 'Failed to unblock user'}), 500

@app.route('/api/users/blocked', methods=['GET'])
@login_required
def get_blocked_users():
    """Get list of blocked users"""
    try:
        db = get_db()
        blocked = db.execute('''
            SELECT u.id, u.username, u.avatar, bu.blocked_at
            FROM blocked_users bu
            JOIN users u ON bu.blocked_user_id = u.id
            WHERE bu.user_id = ?
        ''', (session['user_id'],)).fetchall()
        
        return jsonify({'blocked_users': [dict(b) for b in blocked]})
        
    except Exception as e:
        logger.error(f"Get blocked users error: {e}")
        return jsonify({'error': 'Failed to get blocked users'}), 500

# ==================== CHAT ROUTES ====================

@app.route('/api/chats', methods=['GET'])
@login_required
def get_chats():
    """Get all chats for current user"""
    try:
        db = get_db()
        user_id = session['user_id']
        
        # Get all chats user is member of
        chats = db.execute('''
            SELECT c.id, c.type, c.name, c.avatar, c.description, c.created_at,
                   cm.role,
                   (SELECT COUNT(*) FROM messages m 
                    WHERE m.chat_id = c.id 
                    AND m.sender_id != ? 
                    AND m.is_deleted = 0
                    AND m.id NOT IN (
                        SELECT ms.message_id FROM message_status ms 
                        WHERE ms.user_id = ? AND ms.status = 'read'
                    )) as unread_count
            FROM chats c
            JOIN chat_members cm ON c.id = cm.chat_id
            WHERE cm.user_id = ?
            ORDER BY (
                SELECT MAX(created_at) FROM messages WHERE chat_id = c.id
            ) DESC
        ''', (user_id, user_id, user_id)).fetchall()
        
        result = []
        for chat in chats:
            chat_dict = dict(chat)
            
            # Get last message
            last_msg = db.execute('''
                SELECT m.id, m.content, m.message_type, m.sender_id, m.created_at,
                       u.username as sender_name
                FROM messages m
                JOIN users u ON m.sender_id = u.id
                WHERE m.chat_id = ? AND m.is_deleted = 0
                ORDER BY m.created_at DESC
                LIMIT 1
            ''', (chat['id'],)).fetchone()
            
            chat_dict['last_message'] = dict(last_msg) if last_msg else None
            
            # For personal chats, get other user info
            if chat['type'] == 'personal':
                other_user = db.execute('''
                    SELECT u.id, u.username, u.avatar, u.status
                    FROM chat_members cm
                    JOIN users u ON cm.user_id = u.id
                    WHERE cm.chat_id = ? AND cm.user_id != ?
                    LIMIT 1
                ''', (chat['id'], user_id)).fetchone()
                chat_dict['other_user'] = dict(other_user) if other_user else None
            
            # Get member count for groups/channels
            if chat['type'] in ('group', 'channel'):
                member_count = db.execute('''
                    SELECT COUNT(*) as count FROM chat_members WHERE chat_id = ?
                ''', (chat['id'],)).fetchone()['count']
                chat_dict['member_count'] = member_count
            
            result.append(chat_dict)
        
        return jsonify({'chats': result})
        
    except Exception as e:
        logger.error(f"Get chats error: {e}")
        return jsonify({'error': 'Failed to get chats'}), 500

@app.route('/api/chats/personal', methods=['POST'])
@login_required
def create_personal_chat():
    """Create or get personal chat with another user"""
    try:
        data = request.get_json()
        other_user_id = data.get('user_id')
        
        if not other_user_id:
            return jsonify({'error': 'User ID is required'}), 400
        
        user_id = session['user_id']
        
        # Check if users are blocked
        db = get_db()
        blocked = db.execute('''
            SELECT COUNT(*) as count FROM blocked_users
            WHERE (user_id = ? AND blocked_user_id = ?)
               OR (user_id = ? AND blocked_user_id = ?)
        ''', (user_id, other_user_id, other_user_id, user_id)).fetchone()['count']
        
        if blocked > 0:
            return jsonify({'error': 'Cannot chat with blocked user'}), 403
        
        # Check if chat already exists
        existing_chat = db.execute('''
            SELECT c.id FROM chats c
            JOIN chat_members cm1 ON c.id = cm1.chat_id AND cm1.user_id = ?
            JOIN chat_members cm2 ON c.id = cm2.chat_id AND cm2.user_id = ?
            WHERE c.type = 'personal'
            LIMIT 1
        ''', (user_id, other_user_id)).fetchone()
        
        if existing_chat:
            return jsonify({'chat_id': existing_chat['id']})
        
        # Create new personal chat
        cursor = db.execute('''
            INSERT INTO chats (type, creator_id)
            VALUES ('personal', ?)
        ''', (user_id,))
        chat_id = cursor.lastrowid
        
        # Add both users as members
        db.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                  (chat_id, user_id, 'owner'))
        db.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                  (chat_id, other_user_id, 'member'))
        
        db.commit()
        
        return jsonify({'chat_id': chat_id}), 201
        
    except Exception as e:
        logger.error(f"Create personal chat error: {e}")
        return jsonify({'error': 'Failed to create chat'}), 500

@app.route('/api/chats/group', methods=['POST'])
@login_required
def create_group_chat():
    """Create group chat"""
    try:
        data = request.get_json()
        name = data.get('name', '').strip()
        member_ids = data.get('members', [])
        description = data.get('description', '')
        
        if not name:
            return jsonify({'error': 'Group name is required'}), 400
        
        if len(member_ids) < 2:
            return jsonify({'error': 'At least 2 members required'}), 400
        
        user_id = session['user_id']
        
        # Handle group avatar
        avatar_path = None
        if 'avatar' in request.files:
            file = request.files['avatar']
            if file and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                ext = filename.rsplit('.', 1)[1].lower()
                avatar_filename = f"group_{int(time.time())}_{secrets.token_hex(8)}.{ext}"
                file.save(os.path.join(Config.UPLOAD_FOLDER, avatar_filename))
                avatar_path = f"/uploads/{avatar_filename}"
        
        db = get_db()
        
        # Create group
        cursor = db.execute('''
            INSERT INTO chats (type, name, avatar, description, creator_id)
            VALUES ('group', ?, ?, ?, ?)
        ''', (name, avatar_path, description, user_id))
        chat_id = cursor.lastrowid
        
        # Add creator as owner
        db.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                  (chat_id, user_id, 'owner'))
        
        # Add members
        for member_id in member_ids:
            if member_id != user_id:
                db.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                          (chat_id, member_id, 'member'))
        
        db.commit()
        
        logger.info(f"Group chat created: {name} (ID: {chat_id})")
        
        return jsonify({'chat_id': chat_id}), 201
        
    except Exception as e:
        logger.error(f"Create group chat error: {e}")
        return jsonify({'error': 'Failed to create group'}), 500

@app.route('/api/chats/channel', methods=['POST'])
@login_required
def create_channel():
    """Create channel"""
    try:
        data = request.get_json()
        name = data.get('name', '').strip()
        description = data.get('description', '')
        
        if not name:
            return jsonify({'error': 'Channel name is required'}), 400
        
        user_id = session['user_id']
        
        # Handle channel avatar
        avatar_path = None
        if 'avatar' in request.files:
            file = request.files['avatar']
            if file and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                ext = filename.rsplit('.', 1)[1].lower()
                avatar_filename = f"channel_{int(time.time())}_{secrets.token_hex(8)}.{ext}"
                file.save(os.path.join(Config.UPLOAD_FOLDER, avatar_filename))
                avatar_path = f"/uploads/{avatar_filename}"
        
        db = get_db()
        
        # Create channel
        cursor = db.execute('''
            INSERT INTO chats (type, name, avatar, description, creator_id)
            VALUES ('channel', ?, ?, ?, ?)
        ''', (name, avatar_path, description, user_id))
        chat_id = cursor.lastrowid
        
        # Add creator as owner
        db.execute('INSERT INTO chat_members (chat_id, user_id, role) VALUES (?, ?, ?)',
                  (chat_id, user_id, 'owner'))
        
        db.commit()
        
        logger.info(f"Channel created: {name} (ID: {chat_id})")
        
        return jsonify({'chat_id': chat_id}), 201
        
    except Exception as e:
        logger.error(f"Create channel error: {e}")
        return jsonify({'error': 'Failed to create channel'}), 500

@app.route('/api/chats/<int:chat_id>', methods=['GET'])
@login_required
def get_chat(chat_id):
    """Get chat details"""
    try:
        db = get_db()
        user_id = session['user_id']
        
        # Check membership
        member = db.execute('''
            SELECT role FROM chat_members WHERE chat_id = ? AND user_id = ?
        ''', (chat_id, user_id)).fetchone()
        
        if not member:
            return jsonify({'error': 'Access denied'}), 403
        
        chat = db.execute('''
            SELECT c.*, cm.role
            FROM chats c
            JOIN chat_members cm ON c.id = cm.chat_id
            WHERE c.id = ? AND cm.user_id = ?
        ''', (chat_id, user_id)).fetchone()
        
        if not chat:
            return jsonify({'error': 'Chat not found'}), 404
        
        chat_dict = dict(chat)
        
        # Get members
        members = db.execute('''
            SELECT u.id, u.username, u.avatar, u.status, cm.role, cm.joined_at
            FROM chat_members cm
            JOIN users u ON cm.user_id = u.id
            WHERE cm.chat_id = ?
        ''', (chat_id,)).fetchall()
        
        chat_dict['members'] = [dict(m) for m in members]
        
        return jsonify({'chat': chat_dict})
        
    except Exception as e:
        logger.error(f"Get chat error: {e}")
        return jsonify({'error': 'Failed to get chat'}), 500

@app.route('/api/chats/<int:chat_id>/members', methods=['POST'])
@login_required
def add_chat_member(chat_id):
    """Add member to chat"""
    try:
        data = request.get_json()
        user_id = session['user_id']
        new_member_id = data.get('user_id')
        
        if not new_member_id:
            return jsonify({'error': 'User ID is required'}), 400
        
        db = get_db()
        
        # Check if current user is admin/owner
        member = db.execute('''
            SELECT role FROM chat_members WHERE chat_id = ? AND user_id = ?
        ''', (chat_id, user_id)).fetchone()
        
        if not member or member['role'] not in ('owner', 'admin'):
            return jsonify({'error': 'Insufficient permissions'}), 403
        
        # Check if already member
        existing = db.execute('''
            SELECT COUNT(*) as count FROM chat_members
            WHERE chat_id = ? AND user_id = ?
        ''', (chat_id, new_member_id)).fetchone()['count']
        
        if existing > 0:
            return jsonify({'error': 'User is already a member'}), 409
        
        # Add member
        db.execute('''
            INSERT INTO chat_members (chat_id, user_id, role)
            VALUES (?, ?, ?)
        ''', (chat_id, new_member_id, 'member'))
        
        db.commit()
        
        return jsonify({'message': 'Member added successfully'})
        
    except Exception as e:
        logger.error(f"Add member error: {e}")
        return jsonify({'error': 'Failed to add member'}), 500

@app.route('/api/chats/<int:chat_id>/archive', methods=['POST'])
@login_required
def archive_chat(chat_id):
    """Archive/unarchive chat"""
    try:
        db = get_db()
        user_id = session['user_id']
        
        # Check membership
        member = db.execute('''
            SELECT COUNT(*) as count FROM chat_members
            WHERE chat_id = ? AND user_id = ?
        ''', (chat_id, user_id)).fetchone()['count']
        
        if member == 0:
            return jsonify({'error': 'Access denied'}), 403
        
        chat = db.execute('SELECT is_archived FROM chats WHERE id = ?', (chat_id,)).fetchone()
        
        new_status = 0 if chat['is_archived'] else 1
        db.execute('UPDATE chats SET is_archived = ? WHERE id = ?', (new_status, chat_id))
        db.commit()
        
        return jsonify({'message': 'Chat archived' if new_status else 'Chat unarchived'})
        
    except Exception as e:
        logger.error(f"Archive chat error: {e}")
        return jsonify({'error': 'Failed to archive chat'}), 500

@app.route('/api/chats/<int:chat_id>/pin', methods=['POST'])
@login_required
def pin_chat(chat_id):
    """Pin/unpin chat"""
    try:
        # For simplicity, we'll use a separate table or field
        # Here we just return success as implementation detail
        return jsonify({'message': 'Chat pinned/unpinned'})
        
    except Exception as e:
        logger.error(f"Pin chat error: {e}")
        return jsonify({'error': 'Failed to pin chat'}), 500

# ==================== MESSAGE ROUTES ====================

@app.route('/api/chats/<int:chat_id>/messages', methods=['GET'])
@login_required
def get_messages(chat_id):
    """Get messages from chat with pagination"""
    try:
        db = get_db()
        user_id = session['user_id']
        
        # Check membership
        member = db.execute('''
            SELECT COUNT(*) as count FROM chat_members
            WHERE chat_id = ? AND user_id = ?
        ''', (chat_id, user_id)).fetchone()['count']
        
        if member == 0:
            return jsonify({'error': 'Access denied'}), 403
        
        # Pagination
        limit = int(request.args.get('limit', 50))
        offset = int(request.args.get('offset', 0))
        
        # Search within chat
        search_query = request.args.get('search', '').strip()
        
        if search_query:
            messages = db.execute('''
                SELECT m.*, u.username as sender_name, u.avatar as sender_avatar,
                       reply_msg.content as reply_content,
                       fwd_msg.content as forwarded_content
                FROM messages m
                JOIN users u ON m.sender_id = u.id
                LEFT JOIN messages reply_msg ON m.reply_to = reply_msg.id
                LEFT JOIN messages fwd_msg ON m.forwarded_from = fwd_msg.id
                WHERE m.chat_id = ? 
                AND m.is_deleted = 0
                AND (m.content LIKE ? OR m.deleted_for_user IS NULL OR m.deleted_for_user != ?)
                ORDER BY m.created_at DESC
                LIMIT ? OFFSET ?
            ''', (chat_id, f'%{search_query}%', user_id, limit, offset)).fetchall()
        else:
            messages = db.execute('''
                SELECT m.*, u.username as sender_name, u.avatar as sender_avatar,
                       reply_msg.content as reply_content,
                       fwd_msg.content as forwarded_content
                FROM messages m
                JOIN users u ON m.sender_id = u.id
                LEFT JOIN messages reply_msg ON m.reply_to = reply_msg.id
                LEFT JOIN messages fwd_msg ON m.forwarded_from = fwd_msg.id
                WHERE m.chat_id = ? 
                AND m.is_deleted = 0
                AND (m.deleted_for_user IS NULL OR m.deleted_for_user != ?)
                ORDER BY m.created_at DESC
                LIMIT ? OFFSET ?
            ''', (chat_id, user_id, limit, offset)).fetchall()
        
        # Mark messages as read
        unread_messages = db.execute('''
            SELECT m.id FROM messages m
            LEFT JOIN message_status ms ON m.id = ms.message_id AND ms.user_id = ?
            WHERE m.chat_id = ? 
            AND m.sender_id != ?
            AND (ms.status IS NULL OR ms.status != 'read')
        ''', (user_id, chat_id, user_id)).fetchall()
        
        for msg in unread_messages:
            db.execute('''
                INSERT OR REPLACE INTO message_status (message_id, user_id, status, timestamp)
                VALUES (?, ?, 'read', CURRENT_TIMESTAMP)
            ''', (msg['id'], user_id))
        
        db.commit()
        
        # Reverse to get chronological order
        messages_list = [dict(m) for m in messages]
        messages_list.reverse()
        
        return jsonify({
            'messages': messages_list,
            'has_more': len(messages_list) == limit
        })
        
    except Exception as e:
        logger.error(f"Get messages error: {e}")
        return jsonify({'error': 'Failed to get messages'}), 500

@app.route('/api/chats/<int:chat_id>/messages', methods=['POST'])
@login_required
def send_message(chat_id):
    """Send message to chat"""
    try:
        data = request.form.to_dict()
        user_id = session['user_id']
        
        # Check membership
        db = get_db()
        member = db.execute('''
            SELECT role FROM chat_members WHERE chat_id = ? AND user_id = ?
        ''', (chat_id, user_id)).fetchone()
        
        if not member:
            return jsonify({'error': 'Access denied'}), 403
        
        # For channels, only owner/admin can post
        chat = db.execute('SELECT type FROM chats WHERE id = ?', (chat_id,)).fetchone()
        if chat['type'] == 'channel' and member['role'] not in ('owner', 'admin'):
            return jsonify({'error': 'Only admins can post in channels'}), 403
        
        content = data.get('content', '').strip()
        message_type = data.get('message_type', 'text')
        reply_to = data.get('reply_to', None)
        
        # Handle file upload
        file_path = None
        if 'file' in request.files:
            file = request.files['file']
            if file and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                ext = filename.rsplit('.', 1)[1].lower()
                file_filename = f"{int(time.time())}_{secrets.token_hex(16)}.{ext}"
                file.save(os.path.join(Config.UPLOAD_FOLDER, file_filename))
                file_path = f"/uploads/{file_filename}"
                
                # Determine message type from file
                if ext in ('png', 'jpg', 'jpeg', 'gif', 'webp'):
                    message_type = 'image'
                elif ext in ('mp4', 'webm'):
                    message_type = 'video'
                elif ext in ('mp3', 'wav', 'ogg'):
                    message_type = 'audio'
                else:
                    message_type = 'file'
        
        # Validate content
        if not content and not file_path:
            return jsonify({'error': 'Message content or file is required'}), 400
        
        # Create message
        cursor = db.execute('''
            INSERT INTO messages (chat_id, sender_id, content, message_type, file_path, reply_to)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (chat_id, user_id, content, message_type, file_path, reply_to))
        
        message_id = cursor.lastrowid
        
        # Set message status for sender
        db.execute('''
            INSERT INTO message_status (message_id, user_id, status)
            VALUES (?, ?, 'read')
        ''', (message_id, user_id))
        
        # Set status 'delivered' for other members
        members = db.execute('''
            SELECT user_id FROM chat_members WHERE chat_id = ? AND user_id != ?
        ''', (chat_id, user_id)).fetchall()
        
        for member_row in members:
            db.execute('''
                INSERT INTO message_status (message_id, user_id, status)
                VALUES (?, ?, 'delivered')
            ''', (message_id, member_row['user_id']))
        
        db.commit()
        
        # Get complete message data
        message = db.execute('''
            SELECT m.*, u.username as sender_name, u.avatar as sender_avatar
            FROM messages m
            JOIN users u ON m.sender_id = u.id
            WHERE m.id = ?
        ''', (message_id,)).fetchone()
        
        message_data = dict(message)
        
        # Notify other members
        notify_chat_members(chat_id, message_data, exclude_user_id=user_id)
        
        logger.info(f"Message sent in chat {chat_id} by user {user_id}")
        
        return jsonify({'message': message_data}), 201
        
    except Exception as e:
        logger.error(f"Send message error: {e}")
        return jsonify({'error': 'Failed to send message'}), 500

@app.route('/api/messages/<int:message_id>', methods=['PUT'])
@login_required
def edit_message(message_id):
    """Edit message"""
    try:
        data = request.get_json()
        user_id = session['user_id']
        new_content = data.get('content', '').strip()
        
        if not new_content:
            return jsonify({'error': 'Content is required'}), 400
        
        db = get_db()
        
        # Check ownership
        message = db.execute('''
            SELECT sender_id, chat_id FROM messages WHERE id = ?
        ''', (message_id,)).fetchone()
        
        if not message:
            return jsonify({'error': 'Message not found'}), 404
        
        if message['sender_id'] != user_id:
            return jsonify({'error': 'Cannot edit other users messages'}), 403
        
        # Update message
        db.execute('''
            UPDATE messages 
            SET content = ?, is_edited = 1, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (new_content, message_id))
        
        db.commit()
        
        # Notify chat members
        updated_message = db.execute('''
            SELECT m.*, u.username as sender_name
            FROM messages m
            JOIN users u ON m.sender_id = u.id
            WHERE m.id = ?
        ''', (message_id,)).fetchone()
        
        notify_chat_members(message['chat_id'], dict(updated_message))
        
        return jsonify({'message': 'Message edited successfully'})
        
    except Exception as e:
        logger.error(f"Edit message error: {e}")
        return jsonify({'error': 'Failed to edit message'}), 500

@app.route('/api/messages/<int:message_id>', methods=['DELETE'])
@login_required
def delete_message(message_id):
    """Delete message"""
    try:
        data = request.get_json()
        user_id = session['user_id']
        delete_for_all = data.get('delete_for_all', False)
        
        db = get_db()
        
        message = db.execute('''
            SELECT sender_id, chat_id FROM messages WHERE id = ?
        ''', (message_id,)).fetchone()
        
        if not message:
            return jsonify({'error': 'Message not found'}), 404
        
        if delete_for_all:
            # Check if user is sender or admin
            if message['sender_id'] != user_id:
                chat_member = db.execute('''
                    SELECT role FROM chat_members 
                    WHERE chat_id = ? AND user_id = ?
                ''', (message['chat_id'], user_id)).fetchone()
                
                if not chat_member or chat_member['role'] not in ('owner', 'admin'):
                    return jsonify({'error': 'Cannot delete this message'}), 403
            
            # Delete for everyone
            db.execute('''
                UPDATE messages SET is_deleted = 1 WHERE id = ?
            ''', (message_id,))
        else:
            # Delete only for current user
            db.execute('''
                UPDATE messages SET deleted_for_user = ? WHERE id = ?
            ''', (user_id, message_id))
        
        db.commit()
        
        # Notify chat members
        notify_chat_members(message['chat_id'], {
            'type': 'message_deleted',
            'message_id': message_id,
            'chat_id': message['chat_id']
        })
        
        return jsonify({'message': 'Message deleted successfully'})
        
    except Exception as e:
        logger.error(f"Delete message error: {e}")
        return jsonify({'error': 'Failed to delete message'}), 500

@app.route('/api/messages/<int:message_id>/forward', methods=['POST'])
@login_required
def forward_message(message_id):
    """Forward message to another chat"""
    try:
        data = request.get_json()
        target_chat_id = data.get('chat_id')
        user_id = session['user_id']
        
        if not target_chat_id:
            return jsonify({'error': 'Target chat ID is required'}), 400
        
        db = get_db()
        
        # Check access to original message
        message = db.execute('''
            SELECT * FROM messages WHERE id = ? AND is_deleted = 0
        ''', (message_id,)).fetchone()
        
        if not message:
            return jsonify({'error': 'Message not found'}), 404
        
        # Check membership in target chat
        member = db.execute('''
            SELECT COUNT(*) as count FROM chat_members
            WHERE chat_id = ? AND user_id = ?
        ''', (target_chat_id, user_id)).fetchone()['count']
        
        if member == 0:
            return jsonify({'error': 'Access denied to target chat'}), 403
        
        # Create forwarded message
        cursor = db.execute('''
            INSERT INTO messages (chat_id, sender_id, content, message_type, file_path, forwarded_from)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (target_chat_id, user_id, message['content'], message['message_type'],
              message['file_path'], message_id))
        
        forwarded_id = cursor.lastrowid
        
        # Set statuses
        db.execute('''
            INSERT INTO message_status (message_id, user_id, status)
            VALUES (?, ?, 'read')
        ''', (forwarded_id, user_id))
        
        members = db.execute('''
            SELECT user_id FROM chat_members WHERE chat_id = ? AND user_id != ?
        ''', (target_chat_id, user_id)).fetchall()
        
        for member_row in members:
            db.execute('''
                INSERT INTO message_status (message_id, user_id, status)
                VALUES (?, ?, 'delivered')
            ''', (forwarded_id, member_row['user_id']))
        
        db.commit()
        
        # Notify target chat members
        forwarded_msg = db.execute('''
            SELECT m.*, u.username as sender_name
            FROM messages m
            JOIN users u ON m.sender_id = u.id
            WHERE m.id = ?
        ''', (forwarded_id,)).fetchone()
        
        notify_chat_members(target_chat_id, dict(forwarded_msg))
        
        return jsonify({'message': 'Message forwarded successfully'})
        
    except Exception as e:
        logger.error(f"Forward message error: {e}")
        return jsonify({'error': 'Failed to forward message'}), 500

@app.route('/api/chats/<int:chat_id>/typing', methods=['POST'])
@login_required
def typing_indicator(chat_id):
    """Send typing indicator"""
    try:
        user_id = session['user_id']
        
        # Notify other members
        notify_chat_members(chat_id, {
            'type': 'typing',
            'user_id': user_id,
            'chat_id': chat_id
        }, exclude_user_id=user_id)
        
        return jsonify({'status': 'ok'})
        
    except Exception as e:
        logger.error(f"Typing indicator error: {e}")
        return jsonify({'error': 'Failed'}), 500

# ==================== FILE ROUTES ====================

@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    """Serve uploaded files"""
    return send_from_directory(Config.UPLOAD_FOLDER, filename)

@app.route('/api/upload', methods=['POST'])
@login_required
def upload_file():
    """Upload file endpoint"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if not allowed_file(file.filename):
            return jsonify({'error': 'File type not allowed'}), 400
        
        filename = secure_filename(file.filename)
        ext = filename.rsplit('.', 1)[1].lower()
        unique_filename = f"{int(time.time())}_{secrets.token_hex(16)}.{ext}"
        
        file.save(os.path.join(Config.UPLOAD_FOLDER, unique_filename))
        
        return jsonify({
            'file_path': f"/uploads/{unique_filename}",
            'filename': filename,
            'size': os.path.getsize(os.path.join(Config.UPLOAD_FOLDER, unique_filename))
        })
        
    except Exception as e:
        logger.error(f"Upload error: {e}")
        return jsonify({'error': 'Upload failed'}), 500

# ==================== STICKER ROUTES ====================

@app.route('/api/stickers', methods=['GET'])
@login_required
def get_stickers():
    """Get available stickers"""
    try:
        db = get_db()
        stickers = db.execute('SELECT * FROM stickers').fetchall()
        
        return jsonify({'stickers': [dict(s) for s in stickers]})
        
    except Exception as e:
        logger.error(f"Get stickers error: {e}")
        return jsonify({'error': 'Failed to get stickers'}), 500

# ==================== EXPORT ROUTES ====================

@app.route('/api/chats/<int:chat_id>/export', methods=['GET'])
@login_required
def export_chat(chat_id):
    """Export chat history"""
    try:
        db = get_db()
        user_id = session['user_id']
        
        # Check membership
        member = db.execute('''
            SELECT COUNT(*) as count FROM chat_members
            WHERE chat_id = ? AND user_id = ?
        ''', (chat_id, user_id)).fetchone()['count']
        
        if member == 0:
            return jsonify({'error': 'Access denied'}), 403
        
        format_type = request.args.get('format', 'json')
        
        messages = db.execute('''
            SELECT m.*, u.username as sender_name
            FROM messages m
            JOIN users u ON m.sender_id = u.id
            WHERE m.chat_id = ? AND m.is_deleted = 0
            ORDER BY m.created_at ASC
        ''', (chat_id,)).fetchall()
        
        if format_type == 'json':
            export_data = {
                'chat_id': chat_id,
                'exported_at': datetime.now().isoformat(),
                'messages': [dict(m) for m in messages]
            }
            
            response = Response(
                json.dumps(export_data, indent=2, default=str),
                mimetype='application/json',
                headers={'Content-Disposition': f'attachment; filename=chat_{chat_id}.json'}
            )
            return response
        
        else:  # txt format
            txt_content = f"Chat Export - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            for msg in messages:
                timestamp = msg['created_at']
                sender = msg['sender_name']
                content = msg['content'] or '[Media]'
                txt_content += f"[{timestamp}] {sender}: {content}\n"
            
            response = Response(
                txt_content,
                mimetype='text/plain',
                headers={'Content-Disposition': f'attachment; filename=chat_{chat_id}.txt'}
            )
            return response
        
    except Exception as e:
        logger.error(f"Export chat error: {e}")
        return jsonify({'error': 'Failed to export chat'}), 500

# ==================== REAL-TIME (SSE) ====================

@app.route('/api/stream')
@login_required
def stream():
    """Server-Sent Events endpoint for real-time updates"""
    def event_stream():
        user_id = session['user_id']
        queue = Queue()
        
        with clients_lock:
            connected_clients[user_id] = queue
        
        try:
            while True:
                try:
                    data = queue.get(timeout=30)
                    yield f"data: {json.dumps(data)}\n\n"
                except Empty:
                    yield ": keepalive\n\n"
        except GeneratorExit:
            with clients_lock:
                connected_clients.pop(user_id, None)
    
    response = Response(event_stream(), mimetype='text/event-stream')
    response.headers['Cache-Control'] = 'no-cache'
    response.headers['Connection'] = 'keep-alive'
    response.headers['Access-Control-Allow-Origin'] = '*'
    return response

# ==================== ADMIN ROUTES ====================

@app.route('/api/admin/users', methods=['GET'])
@admin_required
def admin_get_users():
    """Get all users (admin only)"""
    try:
        db = get_db()
        users = db.execute('''
            SELECT id, username, email, avatar, bio, status, created_at, 
                   last_seen, is_admin, is_banned
            FROM users
            ORDER BY created_at DESC
        ''').fetchall()
        
        return jsonify({'users': [dict(u) for u in users]})
        
    except Exception as e:
        logger.error(f"Admin get users error: {e}")
        return jsonify({'error': 'Failed to get users'}), 500

@app.route('/api/admin/users/<int:user_id>/ban', methods=['POST'])
@admin_required
def admin_ban_user(user_id):
    """Ban user (admin only)"""
    try:
        db = get_db()
        db.execute('UPDATE users SET is_banned = 1 WHERE id = ?', (user_id,))
        db.commit()
        
        log_admin_action(session['user_id'], 'ban_user', f'Banned user ID: {user_id}')
        
        return jsonify({'message': 'User banned successfully'})
        
    except Exception as e:
        logger.error(f"Admin ban user error: {e}")
        return jsonify({'error': 'Failed to ban user'}), 500

@app.route('/api/admin/users/<int:user_id>/unban', methods=['POST'])
@admin_required
def admin_unban_user(user_id):
    """Unban user (admin only)"""
    try:
        db = get_db()
        db.execute('UPDATE users SET is_banned = 0 WHERE id = ?', (user_id,))
        db.commit()
        
        log_admin_action(session['user_id'], 'unban_user', f'Unbanned user ID: {user_id}')
        
        return jsonify({'message': 'User unbanned successfully'})
        
    except Exception as e:
        logger.error(f"Admin unban user error: {e}")
        return jsonify({'error': 'Failed to unban user'}), 500

@app.route('/api/admin/users/<int:user_id>', methods=['DELETE'])
@admin_required
def admin_delete_user(user_id):
    """Delete user (admin only)"""
    try:
        db = get_db()
        db.execute('DELETE FROM users WHERE id = ?', (user_id,))
        db.commit()
        
        log_admin_action(session['user_id'], 'delete_user', f'Deleted user ID: {user_id}')
        
        return jsonify({'message': 'User deleted successfully'})
        
    except Exception as e:
        logger.error(f"Admin delete user error: {e}")
        return jsonify({'error': 'Failed to delete user'}), 500

@app.route('/api/admin/stats', methods=['GET'])
@admin_required
def admin_stats():
    """Get platform statistics (admin only)"""
    try:
        db = get_db()
        
        total_users = db.execute('SELECT COUNT(*) as count FROM users').fetchone()['count']
        total_messages = db.execute('SELECT COUNT(*) as count FROM messages').fetchone()['count']
        total_chats = db.execute('SELECT COUNT(*) as count FROM chats').fetchone()['count']
        active_users = db.execute('''
            SELECT COUNT(*) as count FROM users 
            WHERE last_seen > datetime('now', '-24 hours')
        ''').fetchone()['count']
        
        return jsonify({
            'total_users': total_users,
            'total_messages': total_messages,
            'total_chats': total_chats,
            'active_users_24h': active_users
        })
        
    except Exception as e:
        logger.error(f"Admin stats error: {e}")
        return jsonify({'error': 'Failed to get stats'}), 500

@app.route('/api/admin/logs', methods=['GET'])
@admin_required
def admin_logs():
    """Get admin logs (admin only)"""
    try:
        db = get_db()
        limit = int(request.args.get('limit', 100))
        
        logs = db.execute('''
            SELECT al.*, u.username as admin_name
            FROM admin_logs al
            JOIN users u ON al.admin_id = u.id
            ORDER BY al.timestamp DESC
            LIMIT ?
        ''', (limit,)).fetchall()
        
        return jsonify({'logs': [dict(l) for l in logs]})
        
    except Exception as e:
        logger.error(f"Admin logs error: {e}")
        return jsonify({'error': 'Failed to get logs'}), 500

@app.route('/api/admin/backup', methods=['POST'])
@admin_required
def admin_backup():
    """Backup database (admin only)"""
    try:
        import shutil
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_path = f'/tmp/backup_{timestamp}.db'
        
        shutil.copy2(Config.DATABASE, backup_path)
        
        log_admin_action(session['user_id'], 'backup', f'Created backup: {backup_path}')
        
        return jsonify({
            'message': 'Backup created successfully',
            'backup_path': backup_path
        })
        
    except Exception as e:
        logger.error(f"Admin backup error: {e}")
        return jsonify({'error': 'Failed to create backup'}), 500

@app.route('/api/admin/export-db', methods=['GET'])
@admin_required
def admin_export_db():
    """Export database (admin only)"""
    try:
        return send_from_directory(
            '/tmp', 
            'messenger.db',
            as_attachment=True,
            download_name=f'messenger_backup_{datetime.now().strftime("%Y%m%d_%H%M%S")}.db'
        )
        
    except Exception as e:
        logger.error(f"Admin export DB error: {e}")
        return jsonify({'error': 'Failed to export database'}), 500

# ==================== MAIN ROUTE ====================

@app.route('/')
def index():
    """Serve main application"""
    return send_from_directory('.', 'index.html')

# ==================== ERROR HANDLERS ====================

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal server error: {error}")
    return jsonify({'error': 'Internal server error'}), 500

@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({'error': 'File too large. Max size is 50MB'}), 413

# ==================== STARTUP ====================

if __name__ == '__main__':
    # Initialize database
    init_db()
    
    logger.info("Starting Messenger Server...")
    logger.info("Default admin credentials: admin / admin123")
    logger.info("Test users: alice, bob, charlie (password: password123)")
    
    # Run server
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=True,
        threaded=True
    )
