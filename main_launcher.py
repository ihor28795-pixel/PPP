#!/usr/bin/env python3
"""
Security Scanner PRO - Main Launcher
Главный файл запуска с интеграцией базы данных
"""

import os
import sys
from pathlib import Path

def check_dependencies():
    """Проверка установленных зависимостей"""
    required = {
        'ttkbootstrap': 'ttkbootstrap',
        'requests': 'requests',
        'beautifulsoup4': 'bs4',
        'matplotlib': 'matplotlib',
        'reportlab': 'reportlab'
    }
    
    missing = []
    for package, import_name in required.items():
        try:
            __import__(import_name)
        except ImportError:
            missing.append(package)
    
    if missing:
        print("❌ Отсутствуют зависимости:")
        for pkg in missing:
            print(f"   • {pkg}")
        print("\n💡 Запустите: pip install " + " ".join(missing))
        return False
    
    return True

def check_files():
    """Проверка наличия необходимых файлов"""
    required_files = [
        'database_manager.py',
        'database_schema.sql'
    ]
    
    missing = []
    for file in required_files:
        if not Path(file).exists():
            missing.append(file)
    
    if missing:
        print("⚠️ Отсутствуют файлы:")
        for file in missing:
            print(f"   • {file}")
        
        # Создаем database_schema.sql если отсутствует
        if 'database_schema.sql' in missing:
            create_schema_file()
    
    return True

def create_schema_file():
    """Создание файла схемы БД"""
    schema_content = """-- Security Scanner PRO Database Schema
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
    
    try:
        with open('database_schema.sql', 'w', encoding='utf-8') as f:
            f.write(schema_content)
        print("✅ Создан файл database_schema.sql")
    except Exception as e:
        print(f"❌ Ошибка создания схемы: {e}")

def setup_directories():
    """Создание необходимых директорий"""
    directories = [
        'scan_results',
        'downloaded_files',
        'logs',
        'exports',
        'database_backups'
    ]
    
    for directory in directories:
        Path(directory).mkdir(exist_ok=True)
    
    print("✅ Директории созданы")

def initialize_database():
    """Инициализация базы данных"""
    try:
        from database_manager import DatabaseManager
        
        db = DatabaseManager()
        
        # Создаем тестовый проект если нужно
        project_id = db.create_project(1, "Default Project", "Основной проект для сканирования")
        
        if project_id:
            print(f"✅ База данных готова (Project ID: {project_id})")
        else:
            print("✅ База данных уже инициализирована")
        
        db.close()
        return True
        
    except Exception as e:
        print(f"❌ Ошибка инициализации БД: {e}")
        return False

def run_gui():
    """Запуск GUI версии"""
    try:
        # Импортируем и модифицируем security_scanner_pro
        import security_scanner_pro
        from database_manager import DatabaseManager
        
        # Добавляем поддержку БД в приложение
        original_init = security_scanner_pro.SecurityScannerPRO.__init__
        
        def new_init(self):
            original_init(self)
            self.db = DatabaseManager()
            self.current_user_id = 1  # Admin user
            self.current_project_id = 1  # Default project
            self.current_scan_id = None
        
        security_scanner_pro.SecurityScannerPRO.__init__ = new_init
        
        # Модифицируем метод start_scan_thread для сохранения в БД
        original_scan = security_scanner_pro.SecurityScannerPRO.scan_url
        
        def new_scan(self):
            # Создаем новый скан в БД
            url = self.url_entry.get().strip()
            depth = int(self.depth_entry.get())
            
            self.current_scan_id = self.db.create_scan(self.current_project_id, url, depth)
            
            if self.current_scan_id:
                # Сохраняем настройки
                self.db.save_scan_settings(self.current_scan_id, self.settings)
                
                # Запускаем оригинальный скан
                original_scan(self)
                
                # Сохраняем результаты в БД
                self.save_results_to_db()
            else:
                print("❌ Не удалось создать скан в БД")
        
        security_scanner_pro.SecurityScannerPRO.scan_url = new_scan
        
        # Добавляем метод сохранения результатов в БД
        def save_results_to_db(self):
            if not self.current_scan_id:
                return
            
            # Сохраняем emails
            if security_scanner_pro.scan_results['emails']:
                self.db.save_emails(self.current_scan_id, security_scanner_pro.scan_results['emails'])
            
            # Сохраняем телефоны
            if security_scanner_pro.scan_results['phones']:
                self.db.save_phones(self.current_scan_id, security_scanner_pro.scan_results['phones'])
            
            # Сохраняем файлы
            if security_scanner_pro.scan_results['files']:
                self.db.save_files(self.current_scan_id, security_scanner_pro.scan_results['files'])
            
            # Сохраняем credentials
            for pattern_type, creds in security_scanner_pro.scan_results['credentials'].items():
                if creds:
                    self.db.save_credentials(self.current_scan_id, pattern_type, creds)
            
            # Сохраняем advanced patterns
            for pattern_name, patterns in security_scanner_pro.scan_results['advanced_patterns'].items():
                if patterns:
                    self.db.save_advanced_patterns(self.current_scan_id, pattern_name, patterns)
            
            # Сохраняем security headers
            if security_scanner_pro.scan_results['security_headers']:
                self.db.save_security_headers(self.current_scan_id, security_scanner_pro.scan_results['security_headers'])
            
            # Обновляем статус скана
            self.db.update_scan_status(
                self.current_scan_id,
                'completed',
                security_scanner_pro.scan_stats['scanned_pages'],
                security_scanner_pro.scan_stats['found_vulnerabilities']
            )
            
            self.log_message("💾 Результаты сохранены в базу данных", "SUCCESS")
        
        security_scanner_pro.SecurityScannerPRO.save_results_to_db = save_results_to_db
        
        # Запускаем приложение
        app = security_scanner_pro.SecurityScannerPRO()
        app.run()
        
    except ImportError as e:
        print(f"❌ Не найден файл security_scanner_pro.py: {e}")
        print("💡 Убедитесь, что файл находится в той же директории")
        sys.exit(1)
    except Exception as e:
        print(f"❌ Ошибка запуска GUI: {e}")
        sys.exit(1)

def show_menu():
    """Показать главное меню"""
    print("\n" + "="*60)
    print("     🔐 SECURITY SCANNER PRO - ГЛАВНОЕ МЕНЮ")
    print("="*60)
    print("\n1. 🚀 Запустить GUI сканер")
    print("2. 📊 Показать статистику БД")
    print("3. 📋 Список последних сканов")
    print("4. 🗄️  Экспорт БД")
    print("5. ❌ Выход")
    print("\n" + "="*60)

def show_statistics():
    """Показать статистику из БД"""
    try:
        from database_manager import DatabaseManager
        
        with DatabaseManager() as db:
            scans = db.get_all_scans(limit=10)
            
            print("\n" + "="*60)
            print("     📊 СТАТИСТИКА БАЗЫ ДАННЫХ")
            print("="*60)
            
            if not scans:
                print("\n📭 Сканы отсутствуют")
                return
            
            print(f"\n📈 Всего сканов: {len(scans)}")
            print("\n🔍 Последние 10 сканов:")
            print("-"*60)
            
            for scan in scans[:10]:
                status_icon = "✅" if scan['scan_status'] == 'completed' else "⏳"
                print(f"{status_icon} [{scan['scan_id']}] {scan['target_url']}")
                print(f"   Статус: {scan['scan_status']} | Страниц: {scan['pages_scanned']} | Уязвимостей: {scan['vulnerabilities_found']}")
                print(f"   Дата: {scan['started_at']}")
                print()
            
    except Exception as e:
        print(f"❌ Ошибка получения статистики: {e}")

def export_database():
    """Экспорт базы данных"""
    import shutil
    from datetime import datetime
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_file = f"database_backups/scanner_backup_{timestamp}.db"
    
    try:
        shutil.copy2("scanner_database.db", backup_file)
        print(f"✅ База данных экспортирована: {backup_file}")
    except Exception as e:
        print(f"❌ Ошибка экспорта: {e}")

def main():
    """Главная функция"""
    print("\n" + "╔" + "═"*58 + "╗")
    print("║" + " "*15 + "🔐 SECURITY SCANNER PRO 🔐" + " "*15 + "║")
    print("║" + " "*10 + "Professional Vulnerability Analysis Tool" + " "*7 + "║")
    print("╚" + "═"*58 + "╝")
    
    # Проверки
    print("\n🔍 Проверка системы...")
    
    if not check_dependencies():
        sys.exit(1)
    
    check_files()
    setup_directories()
    
    if not initialize_database():
        print("\n⚠️ База данных инициализирована с ошибками, но можно продолжить")
    
    print("\n✅ Система готова к работе!")
    
    # Главное меню
    while True:
        show_menu()
        choice = input("Выберите действие (1-5): ").strip()
        
        if choice == '1':
            print("\n🚀 Запуск GUI сканера...\n")
            run_gui()
            break
        elif choice == '2':
            show_statistics()
            input("\nНажмите Enter для продолжения...")
        elif choice == '3':
            show_statistics()
            input("\nНажмите Enter для продолжения...")
        elif choice == '4':
            export_database()
            input("\nНажмите Enter для продолжения...")
        elif choice == '5':
            print("\n👋 До свидания!")
            break
        else:
            print("\n❌ Неверный выбор. Попробуйте снова.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n👋 Программа прервана пользователем")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Критическая ошибка: {e}")
        sys.exit(1)