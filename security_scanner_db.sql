-- =====================================================
-- Security Scanner PRO - Database Schema
-- File: database_schema.sql
-- =====================================================

-- Таблица пользователей
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    is_active BOOLEAN DEFAULT 1
);

-- Таблица проектов сканирования
CREATE TABLE IF NOT EXISTS scan_projects (
    project_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    project_name VARCHAR(100) NOT NULL,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

-- Таблица сканов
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

-- Настройки сканирования
CREATE TABLE IF NOT EXISTS scan_settings (
    setting_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    max_depth INTEGER DEFAULT 3,
    timeout INTEGER DEFAULT 10,
    user_agent VARCHAR(255),
    enable_advanced BOOLEAN DEFAULT 1,
    check_headers BOOLEAN DEFAULT 1,
    download_files BOOLEAN DEFAULT 0,
    domain_restriction BOOLEAN DEFAULT 1,
    extract_emails BOOLEAN DEFAULT 1,
    extract_phones BOOLEAN DEFAULT 1,
    find_files BOOLEAN DEFAULT 1,
    find_credentials BOOLEAN DEFAULT 1,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Email адреса
CREATE TABLE IF NOT EXISTS scan_emails (
    email_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    email_address VARCHAR(255) NOT NULL,
    found_on_url VARCHAR(500),
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Телефонные номера
CREATE TABLE IF NOT EXISTS scan_phones (
    phone_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    phone_number VARCHAR(50) NOT NULL,
    found_on_url VARCHAR(500),
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Найденные файлы
CREATE TABLE IF NOT EXISTS scan_files (
    file_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    file_url VARCHAR(500) NOT NULL,
    file_name VARCHAR(255),
    file_extension VARCHAR(20),
    file_size INTEGER,
    downloaded BOOLEAN DEFAULT 0,
    local_path VARCHAR(500),
    found_on_url VARCHAR(500),
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Учетные данные
CREATE TABLE IF NOT EXISTS scan_credentials (
    credential_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    pattern_type VARCHAR(50) NOT NULL,
    credential_value TEXT NOT NULL,
    found_on_url VARCHAR(500),
    severity VARCHAR(20) DEFAULT 'high',
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Продвинутые паттерны
CREATE TABLE IF NOT EXISTS scan_advanced_patterns (
    pattern_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    pattern_name VARCHAR(100) NOT NULL,
    pattern_value TEXT NOT NULL,
    found_on_url VARCHAR(500),
    severity VARCHAR(20) DEFAULT 'medium',
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Заголовки безопасности
CREATE TABLE IF NOT EXISTS scan_security_headers (
    header_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    header_name VARCHAR(100) NOT NULL,
    header_status VARCHAR(20) NOT NULL,
    header_value TEXT,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Информация о сервере
CREATE TABLE IF NOT EXISTS scan_server_info (
    server_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    info_key VARCHAR(100) NOT NULL,
    info_value VARCHAR(255),
    is_outdated BOOLEAN DEFAULT 0,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Robots.txt
CREATE TABLE IF NOT EXISTS scan_robots (
    robots_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    robots_content TEXT,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Уязвимости
CREATE TABLE IF NOT EXISTS vulnerabilities (
    vulnerability_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    vuln_type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    found_on_url VARCHAR(500),
    remediation TEXT,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Логи сканирования
CREATE TABLE IF NOT EXISTS scan_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    log_level VARCHAR(20) NOT NULL,
    log_message TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Экспортированные отчеты
CREATE TABLE IF NOT EXISTS scan_reports (
    report_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    report_type VARCHAR(20) NOT NULL,
    report_path VARCHAR(500),
    file_size INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- Индексы
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(scan_status);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_url);
CREATE INDEX IF NOT EXISTS idx_emails_scan ON scan_emails(scan_id);
CREATE INDEX IF NOT EXISTS idx_phones_scan ON scan_phones(scan_id);
CREATE INDEX IF NOT EXISTS idx_files_scan ON scan_files(scan_id);
CREATE INDEX IF NOT EXISTS idx_credentials_scan ON scan_credentials(scan_id);
CREATE INDEX IF NOT EXISTS idx_patterns_scan ON scan_advanced_patterns(scan_id);
CREATE INDEX IF NOT EXISTS idx_headers_scan ON scan_security_headers(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_scan ON vulnerabilities(scan_id);
CREATE INDEX IF NOT EXISTS idx_logs_scan ON scan_logs(scan_id);

-- Представления
CREATE VIEW IF NOT EXISTS v_scan_summary AS
SELECT 
    s.scan_id,
    s.target_url,
    s.scan_status,
    s.pages_scanned,
    s.vulnerabilities_found,
    s.scan_duration,
    COUNT(DISTINCT se.email_id) as email_count,
    COUNT(DISTINCT sp.phone_id) as phone_count,
    COUNT(DISTINCT sf.file_id) as file_count,
    COUNT(DISTINCT sc.credential_id) as credential_count,
    COUNT(DISTINCT sap.pattern_id) as pattern_count
FROM scans s
LEFT JOIN scan_emails se ON s.scan_id = se.scan_id
LEFT JOIN scan_phones sp ON s.scan_id = sp.scan_id
LEFT JOIN scan_files sf ON s.scan_id = sf.scan_id
LEFT JOIN scan_credentials sc ON s.scan_id = sc.scan_id
LEFT JOIN scan_advanced_patterns sap ON s.scan_id = sap.scan_id
GROUP BY s.scan_id;

-- Вставка тестового пользователя (admin/admin123)
INSERT OR IGNORE INTO users (user_id, username, email, password_hash) 
VALUES (1, 'admin', 'admin@securityscanner.local', 'pbkdf2:sha256:admin123');