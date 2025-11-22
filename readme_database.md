# 🔐 Security Scanner PRO - Полная сборка с БД

## 📦 Структура проекта

```
Security_Scanner_PRO/
├── main.py                      # 🚀 Главный файл запуска
├── database_manager.py          # 🗄️ Менеджер базы данных
├── database_schema.sql          # 📋 Схема БД
├── security_scanner_pro.py      # 🎨 GUI приложение
├── scanner_database.db          # 💾 База данных (создается автоматически)
├── install.bat                  # Windows установка
├── setup.py                     # Linux/macOS установка
├── run.py                       # Быстрый запуск
├── README_PRO.md                # Документация
└── database_backups/            # Резервные копии БД
    scan_results/                # Результаты сканов
    downloaded_files/            # Загруженные файлы
    logs/                        # Логи
    exports/                     # Экспорты
```

## 🚀 Быстрый старт

### Вариант 1: Через главный лаунчер (Рекомендуется)

```bash
python main.py
```

Появится интерактивное меню:
```
1. 🚀 Запустить GUI сканер
2. 📊 Показать статистику БД
3. 📋 Список последних сканов
4. 🗄️ Экспорт БД
5. ❌ Выход
```

### Вариант 2: Напрямую GUI

```bash
python security_scanner_pro.py
```

### Вариант 3: Автоустановка

**Windows:**
```bash
install.bat
```

**Linux/macOS:**
```bash
python3 setup.py
```

## 📋 Требования

### Python версия
- Python 3.8 или выше

### Зависимости
```bash
pip install ttkbootstrap reportlab matplotlib requests beautifulsoup4
```

## 🗄️ База данных

### Автоматическая инициализация

При первом запуске `main.py` автоматически:
- ✅ Создает файл `scanner_database.db`
- ✅ Создает все таблицы по схеме
- ✅ Создает тестового пользователя (admin)
- ✅ Создает дефолтный проект

### Структура БД

**Основные таблицы:**
- 👤 `users` - пользователи
- 📁 `scan_projects` - проекты сканирования
- 🔍 `scans` - сканы
- ⚙️ `scan_settings` - настройки
- 📧 `scan_emails` - найденные email
- 📞 `scan_phones` - телефоны
- 📄 `scan_files` - файлы
- 🔐 `scan_credentials` - учетные данные
- 🚀 `scan_advanced_patterns` - продвинутые паттерны
- 🛡️ `scan_security_headers` - заголовки безопасности
- 📊 `scan_server_info` - информация о сервере
- 🤖 `scan_robots` - robots.txt
- ⚠️ `vulnerabilities` - уязвимости
- 📝 `scan_logs` - логи
- 📄 `scan_reports` - отчеты

### Работа с БД через код

```python
from database_manager import DatabaseManager

# Создание соединения
db = DatabaseManager()

# Создание проекта
project_id = db.create_project(user_id=1, project_name="Test Project")

# Создание скана
scan_id = db.create_scan(project_id, "https://example.com", scan_depth=3)

# Сохранение результатов
db.save_emails(scan_id, ["test@example.com"], found_on_url="https://example.com")
db.save_credentials(scan_id, "api_key", ["key123"], severity="high")

# Получение статистики
summary = db.get_scan_summary(scan_id)
print(summary)

# Закрытие соединения
db.close()
```

### Context Manager

```python
with DatabaseManager() as db:
    scans = db.get_all_scans(limit=10)
    for scan in scans:
        print(f"Scan {scan['scan_id']}: {scan['target_url']}")
```

## 🔧 Интеграция с GUI

При запуске через `main.py`, GUI приложение автоматически:

1. **Создает запись скана** в БД перед началом
2. **Сохраняет все результаты** в реальном времени:
   - Email адреса
   - Телефоны
   - Найденные файлы
   - Учетные данные
   - Продвинутые паттерны
   - Заголовки безопасности
3. **Обновляет статистику** по завершении
4. **Сохраняет логи** в таблицу `scan_logs`

## 📊 Просмотр статистики

### Через меню

```bash
python main.py
# Выбрать: 2. Показать статистику БД
```

### Через SQL

```bash
sqlite3 scanner_database.db
```

```sql
-- Все сканы
SELECT * FROM scans ORDER BY started_at DESC LIMIT 10;

-- Сводка по скану
SELECT * FROM v_scan_summary WHERE scan_id = 1;

-- Критические уязвимости
SELECT * FROM v_critical_vulnerabilities;

-- Статистика по email
SELECT COUNT(*) FROM scan_emails WHERE scan_id = 1;
```

## 💾 Резервное копирование

### Автоматически

```bash
python main.py
# Выбрать: 4. Экспорт БД
```

Создаст файл: `database_backups/scanner_backup_YYYYMMDD_HHMMSS.db`

### Вручную

```bash
cp scanner_database.db database_backups/backup_$(date +%Y%m%d).db
```

## 🔍 Примеры использования

### Пример 1: Полный цикл скана с БД

```bash
# 1. Запустить лаунчер
python main.py

# 2. Выбрать "1. Запустить GUI сканер"

# 3. В GUI:
#    - Ввести URL: https://example.com
#    - Установить глубину: 3
#    - Нажать "START SCAN"

# 4. После завершения - все автоматически в БД!

# 5. Проверить результаты через меню:
python main.py
# Выбрать "2. Показать статистику БД"
```

### Пример 2: Программный доступ к результатам

```python
from database_manager import DatabaseManager

with DatabaseManager() as db:
    # Получить последний скан
    scans = db.get_all_scans(limit=1)
    if scans:
        scan_id = scans[0]['scan_id']
        
        # Получить полную информацию
        details = db.get_scan_details(scan_id)
        
        print(f"Target: {details['scan']['target_url']}")
        print(f"Emails found: {len(details['emails'])}")
        print(f"Credentials: {len(details['credentials'])}")
        print(f"Vulnerabilities: {details['scan']['vulnerabilities_found']}")
```

### Пример 3: Экспорт данных

```python
from database_manager import DatabaseManager
import json

with DatabaseManager() as db:
    scan_id = 1
    details = db.get_scan_details(scan_id)
    
    # Экспорт в JSON
    with open(f'scan_{scan_id}_export.json', 'w', encoding='utf-8') as f:
        json.dump(details, f, indent=2, default=str)
    
    print(f"✅ Данные экспортированы в scan_{scan_id}_export.json")
```

## 🛠️ Troubleshooting

### База данных не создается

```bash
# Проверить права на запись
ls -la

# Создать вручную
python
>>> from database_manager import DatabaseManager
>>> db = DatabaseManager()
>>> db.close()
```

### Ошибка "table already exists"

```bash
# Удалить старую БД
rm scanner_database.db

# Перезапустить
python main.py
```

### Миграция старых данных

```python
# Если у вас есть старые результаты в файлах
from database_manager import DatabaseManager
import os
import json

with DatabaseManager() as db:
    # Создать проект для старых данных
    project_id = db.create_project(1, "Migrated Data")
    
    # Создать скан
    scan_id = db.create_scan(project_id, "https://old-scan.com", 3)
    
    # Загрузить старые результаты
    if os.path.exists('old_results/emails.txt'):
        with open('old_results/emails.txt') as f:
            emails = [line.strip() for line in f]
            db.save_emails(scan_id, emails)
    
    print("✅ Миграция завершена")
```

## 📚 API Reference

### DatabaseManager

#### Методы создания

- `create_user(username, email, password_hash)` - создать пользователя
- `create_project(user_id, project_name, description)` - создать проект
- `create_scan(project_id, target_url, scan_depth)` - создать скан

#### Методы сохранения

- `save_scan_settings(scan_id, settings)` - сохранить настройки
- `save_emails(scan_id, emails, found_on_url)` - сохранить email
- `save_phones(scan_id, phones, found_on_url)` - сохранить телефоны
- `save_files(scan_id, files, found_on_url)` - сохранить файлы
- `save_credentials(scan_id, pattern_type, credentials, found_on_url, severity)` - сохранить credentials
- `save_advanced_patterns(scan_id, pattern_name, patterns, found_on_url, severity)` - сохранить паттерны
- `save_security_headers(scan_id, headers)` - сохранить заголовки
- `save_log(scan_id, log_level, log_message)` - сохранить лог

#### Методы получения

- `get_scan_summary(scan_id)` - получить сводку скана
- `get_all_scans(user_id, limit)` - получить список сканов
- `get_scan_details(scan_id)` - получить полную информацию о скане

#### Методы обновления

- `update_scan_status(scan_id, status, pages_scanned, vulnerabilities_found)` - обновить статус

## 🎓 Best Practices

### 1. Всегда используйте Context Manager

```python
# ✅ Правильно
with DatabaseManager() as db:
    db.create_scan(...)

# ❌ Неправильно (можно забыть закрыть)
db = DatabaseManager()
db.create_scan(...)
# забыли db.close()
```

### 2. Обрабатывайте исключения

```python
try:
    with DatabaseManager() as db:
        scan_id = db.create_scan(project_id, url, depth)
        if not scan_id:
            print("Не удалось создать скан")
except Exception as e:
    print(f"Ошибка БД: {e}")
```

### 3. Регулярно делайте бэкапы

```bash
# Добавить в cron (Linux)
0 2 * * * python main.py --export-db
```

### 4. Используйте представления для отчетов

```sql
-- Готовые представления уже созданы
SELECT * FROM v_scan_summary;
SELECT * FROM v_critical_vulnerabilities;
SELECT * FROM v_user_recent_scans;
```

## 🔒 Безопасность

- ⚠️ **Не храните пароли в открытом виде**
- ⚠️ **Используйте хеширование для passwords**
- ⚠️ **Ограничьте доступ к файлу БД**
- ⚠️ **Регулярно делайте резервные копии**

```bash
# Ограничить доступ к БД (Linux)
chmod 600 scanner_database.db
```

## 📞 Поддержка

Если возникли проблемы:

1. Проверьте версию Python: `python --version`
2. Проверьте зависимости: `pip list`
3. Проверьте логи: `logs/`
4. Пересоздайте БД: удалите `scanner_database.db` и перезапустите

## 🎉 Готово!

Теперь у вас полнофункциональный Security Scanner PRO с интегрированной базой данных!

**Запустить:**
```bash
python main.py
```

**Приятного сканирования! 🚀🔐**