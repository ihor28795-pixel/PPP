"""
Security Scanner PRO - Database Manager
Модуль для работы с базой данных SQLite
"""

import sqlite3
import os
from datetime import datetime
from pathlib import Path

class DatabaseManager:
    def __init__(self, db_path="scanner_database.db"):
        """Инициализация менеджера БД"""
        self.db_path = db_path
        self.conn = None
        self.cursor = None
        self.init_database()
        
    def init_database(self):
        """Инициализация базы данных"""
        try:
            self.conn = sqlite3.connect(self.db_path)
            self.conn.row_factory = sqlite3.Row
            self.cursor = self.conn.cursor()
            
            # Загружаем схему из файла
            schema_file = Path("database_schema.sql")
            if schema_file.exists():
                with open(schema_file, 'r', encoding='utf-8') as f:
                    schema = f.read()
                    self.cursor.executescript(schema)
                    self.conn.commit()
            else:
                self._create_schema()
                
            print("✅ База данных инициализирована")
        except Exception as e:
            print(f"❌ Ошибка инициализации БД: {e}")
            
    def _create_schema(self):
        """Создание схемы БД (если файл схемы не найден)"""
        schema = """
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username VARCHAR(50) UNIQUE NOT NULL,
            email VARCHAR(100) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active BOOLEAN DEFAULT 1
        );
        
        CREATE TABLE IF NOT EXISTS scan_projects (
            project_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            project_name VARCHAR(100) NOT NULL,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );
        
        CREATE TABLE IF NOT EXISTS scans (
            scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            target_url VARCHAR(500) NOT NULL,
            scan_depth INTEGER DEFAULT 3,
            scan_status VARCHAR(20) DEFAULT 'pending',
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMP,
            scan_duration REAL,
            pages_scanned INTEGER DEFAULT 0,
            vulnerabilities_found INTEGER DEFAULT 0,
            FOREIGN KEY (project_id) REFERENCES scan_projects(project_id) ON DELETE CASCADE
        );
        
        INSERT OR IGNORE INTO users (user_id, username, email, password_hash) 
        VALUES (1, 'admin', 'admin@securityscanner.local', 'pbkdf2:sha256:admin123');
        """
        self.cursor.executescript(schema)
        self.conn.commit()
        
    def create_user(self, username, email, password_hash):
        """Создание нового пользователя"""
        try:
            self.cursor.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, password_hash)
            )
            self.conn.commit()
            return self.cursor.lastrowid
        except sqlite3.IntegrityError:
            return None
            
    def create_project(self, user_id, project_name, description=""):
        """Создание нового проекта"""
        try:
            self.cursor.execute(
                "INSERT INTO scan_projects (user_id, project_name, description) VALUES (?, ?, ?)",
                (user_id, project_name, description)
            )
            self.conn.commit()
            return self.cursor.lastrowid
        except Exception as e:
            print(f"Ошибка создания проекта: {e}")
            return None
            
    def create_scan(self, project_id, target_url, scan_depth=3):
        """Создание нового скана"""
        try:
            self.cursor.execute(
                "INSERT INTO scans (project_id, target_url, scan_depth, scan_status) VALUES (?, ?, ?, ?)",
                (project_id, target_url, scan_depth, 'running')
            )
            self.conn.commit()
            return self.cursor.lastrowid
        except Exception as e:
            print(f"Ошибка создания скана: {e}")
            return None
            
    def save_scan_settings(self, scan_id, settings):
        """Сохранение настроек скана"""
        try:
            self.cursor.execute("""
                INSERT INTO scan_settings 
                (scan_id, max_depth, timeout, user_agent, enable_advanced, check_headers, 
                 download_files, domain_restriction, extract_emails, extract_phones, 
                 find_files, find_credentials)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_id,
                settings.get('max_depth', 3),
                settings.get('timeout', 10),
                settings.get('user_agent', 'SecurityScannerPRO/1.0'),
                settings.get('enable_advanced', True),
                settings.get('check_headers', True),
                settings.get('download_files', False),
                settings.get('domain_restriction', True),
                settings.get('extract_emails', True),
                settings.get('extract_phones', True),
                settings.get('find_files', True),
                settings.get('find_credentials', True)
            ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка сохранения настроек: {e}")
            return False
            
    def save_emails(self, scan_id, emails, found_on_url=""):
        """Сохранение найденных email"""
        try:
            for email in emails:
                self.cursor.execute(
                    "INSERT INTO scan_emails (scan_id, email_address, found_on_url) VALUES (?, ?, ?)",
                    (scan_id, email, found_on_url)
                )
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка сохранения emails: {e}")
            return False
            
    def save_phones(self, scan_id, phones, found_on_url=""):
        """Сохранение найденных телефонов"""
        try:
            for phone in phones:
                self.cursor.execute(
                    "INSERT INTO scan_phones (scan_id, phone_number, found_on_url) VALUES (?, ?, ?)",
                    (scan_id, phone, found_on_url)
                )
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка сохранения телефонов: {e}")
            return False
            
    def save_files(self, scan_id, files, found_on_url=""):
        """Сохранение найденных файлов"""
        try:
            for file_url in files:
                file_name = file_url.split("/")[-1]
                file_ext = file_name.split(".")[-1] if "." in file_name else ""
                self.cursor.execute(
                    "INSERT INTO scan_files (scan_id, file_url, file_name, file_extension, found_on_url) VALUES (?, ?, ?, ?, ?)",
                    (scan_id, file_url, file_name, file_ext, found_on_url)
                )
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка сохранения файлов: {e}")
            return False
            
    def save_credentials(self, scan_id, pattern_type, credentials, found_on_url="", severity="high"):
        """Сохранение найденных учетных данных"""
        try:
            for cred in credentials:
                self.cursor.execute(
                    "INSERT INTO scan_credentials (scan_id, pattern_type, credential_value, found_on_url, severity) VALUES (?, ?, ?, ?, ?)",
                    (scan_id, pattern_type, str(cred), found_on_url, severity)
                )
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка сохранения credentials: {e}")
            return False
            
    def save_advanced_patterns(self, scan_id, pattern_name, patterns, found_on_url="", severity="medium"):
        """Сохранение продвинутых паттернов"""
        try:
            for pattern in patterns:
                self.cursor.execute(
                    "INSERT INTO scan_advanced_patterns (scan_id, pattern_name, pattern_value, found_on_url, severity) VALUES (?, ?, ?, ?, ?)",
                    (scan_id, pattern_name, str(pattern), found_on_url, severity)
                )
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка сохранения advanced patterns: {e}")
            return False
            
    def save_security_headers(self, scan_id, headers):
        """Сохранение заголовков безопасности"""
        try:
            for header_name, header_status in headers.items():
                self.cursor.execute(
                    "INSERT INTO scan_security_headers (scan_id, header_name, header_status) VALUES (?, ?, ?)",
                    (scan_id, header_name, header_status)
                )
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка сохранения headers: {e}")
            return False
            
    def save_log(self, scan_id, log_level, log_message):
        """Сохранение лога"""
        try:
            self.cursor.execute(
                "INSERT INTO scan_logs (scan_id, log_level, log_message) VALUES (?, ?, ?)",
                (scan_id, log_level, log_message)
            )
            self.conn.commit()
            return True
        except Exception as e:
            return False
            
    def update_scan_status(self, scan_id, status, pages_scanned=0, vulnerabilities_found=0):
        """Обновление статуса скана"""
        try:
            if status == 'completed':
                self.cursor.execute("""
                    UPDATE scans 
                    SET scan_status = ?, 
                        completed_at = ?, 
                        pages_scanned = ?,
                        vulnerabilities_found = ?,
                        scan_duration = (julianday('now') - julianday(started_at)) * 86400
                    WHERE scan_id = ?
                """, (status, datetime.now(), pages_scanned, vulnerabilities_found, scan_id))
            else:
                self.cursor.execute(
                    "UPDATE scans SET scan_status = ? WHERE scan_id = ?",
                    (status, scan_id)
                )
            self.conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка обновления статуса: {e}")
            return False
            
    def get_scan_summary(self, scan_id):
        """Получение сводки по скану"""
        try:
            self.cursor.execute("SELECT * FROM v_scan_summary WHERE scan_id = ?", (scan_id,))
            return dict(self.cursor.fetchone())
        except Exception as e:
            print(f"Ошибка получения сводки: {e}")
            return None
            
    def get_all_scans(self, user_id=None, limit=50):
        """Получение списка всех сканов"""
        try:
            if user_id:
                self.cursor.execute("""
                    SELECT s.*, sp.project_name 
                    FROM scans s 
                    JOIN scan_projects sp ON s.project_id = sp.project_id 
                    WHERE sp.user_id = ? 
                    ORDER BY s.started_at DESC 
                    LIMIT ?
                """, (user_id, limit))
            else:
                self.cursor.execute("""
                    SELECT s.*, sp.project_name 
                    FROM scans s 
                    JOIN scan_projects sp ON s.project_id = sp.project_id 
                    ORDER BY s.started_at DESC 
                    LIMIT ?
                """, (limit,))
            return [dict(row) for row in self.cursor.fetchall()]
        except Exception as e:
            print(f"Ошибка получения списка сканов: {e}")
            return []
            
    def get_scan_details(self, scan_id):
        """Получение полной информации о скане"""
        try:
            details = {}
            
            # Основная информация
            self.cursor.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,))
            details['scan'] = dict(self.cursor.fetchone())
            
            # Emails
            self.cursor.execute("SELECT * FROM scan_emails WHERE scan_id = ?", (scan_id,))
            details['emails'] = [dict(row) for row in self.cursor.fetchall()]
            
            # Phones
            self.cursor.execute("SELECT * FROM scan_phones WHERE scan_id = ?", (scan_id,))
            details['phones'] = [dict(row) for row in self.cursor.fetchall()]
            
            # Files
            self.cursor.execute("SELECT * FROM scan_files WHERE scan_id = ?", (scan_id,))
            details['files'] = [dict(row) for row in self.cursor.fetchall()]
            
            # Credentials
            self.cursor.execute("SELECT * FROM scan_credentials WHERE scan_id = ?", (scan_id,))
            details['credentials'] = [dict(row) for row in self.cursor.fetchall()]
            
            # Advanced patterns
            self.cursor.execute("SELECT * FROM scan_advanced_patterns WHERE scan_id = ?", (scan_id,))
            details['advanced_patterns'] = [dict(row) for row in self.cursor.fetchall()]
            
            # Security headers
            self.cursor.execute("SELECT * FROM scan_security_headers WHERE scan_id = ?", (scan_id,))
            details['security_headers'] = [dict(row) for row in self.cursor.fetchall()]
            
            # Logs
            self.cursor.execute("SELECT * FROM scan_logs WHERE scan_id = ? ORDER BY created_at", (scan_id,))
            details['logs'] = [dict(row) for row in self.cursor.fetchall()]
            
            return details
        except Exception as e:
            print(f"Ошибка получения деталей скана: {e}")
            return None
            
    def close(self):
        """Закрытие соединения с БД"""
        if self.conn:
            self.conn.close()
            print("✅ Соединение с БД закрыто")
            
    def __enter__(self):
        return self
        
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()