import tkinter as tk
from tkinter import messagebox, filedialog
import ttkbootstrap as tb
from ttkbootstrap.constants import *
import requests
from bs4 import BeautifulSoup
import re
from urllib.parse import urljoin, urlparse
import os
import json
from datetime import datetime
import threading
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
import numpy as np
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor
import time

# Глобальные переменные
scan_results = {
    "emails": set(),
    "phones": set(),
    "files": [],
    "credentials": {},
    "security_headers": {},
    "server_info": {},
    "robots_txt": "",
    "advanced_patterns": {}
}
scan_active = False
scan_stats = {
    "scanned_pages": 0,
    "found_vulnerabilities": 0,
    "scan_time": 0
}

# Расширенные паттерны для продвинутого поиска
ADVANCED_PATTERNS = {
    "firebase_url": r"https:\/\/[a-z0-9-]+\.firebaseio\.com",
    "jwt_private": r"-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----",
    "config_vars": r"(?i)(?:SECRET|TOKEN|PASSWORD|KEY)[\w_-]*\s*=\s*[^\s]+",
    "cloudflare_token": r"(?i)cf-[a-z0-9]{20,40}",
    "google_oauth": r"ya29\.[0-9A-Za-z_-]+",
    "ssh_private_key": r"-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----",
    "docker_compose_secrets": r"(?i)(?:MYSQL_PASSWORD|POSTGRES_PASSWORD|REDIS_PASSWORD)\s*:\s*[^\s]+",
    "npm_token": r"npm_[a-zA-Z0-9_-]{36}",
    "github_pat": r"ghp_[a-zA-Z0-9]{36}",
    "aws_session_token": r"(?i)aws[_-]?session[_-]?token\s*[:=]\s*['&quot;]?([a-zA-Z0-9/+=]{250,})['&quot;]?",
    "jwt_secret": r"(?i)jwt[_-]?secret\s*[:=]\s*['&quot;]([^'&quot;]{10,})['&quot;]",
    "database_connection": r"(?i)(?:mysql|postgresql|mongodb|redis)://[^:]+:[^@]+@[^/\s]+",
    "api_endpoint_key": r"(?i)(?:api[_-]?key|apikey)\s*[:=]\s*['&quot;]?([a-zA-Z0-9_\-]{16,})['&quot;]?",
    "crypto_wallet": r"(?:0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})",
    "ssl_certificate": r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----",
    "cookie_secret": r"(?i)cookie[_-]?secret\s*[:=]\s*['&quot;]([^'&quot;]{10,})['&quot;]",
    "bcrypt_hash": r"\$2[aby]?\$[0-9]{2}\$[./A-Za-z0-9]{53}",
    "jwt_token_extended": r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*"
}

# Оригинальные паттерны паролей
PASSWORD_PATTERNS = {
    'email_password': r'([\w\.-]+@[\w\.-]+\.\w+)\s*[:=]\s*([^\s\n]{4,})',
    'user_password': r'(?i)(?:user|username|login)\s*[:=]\s*([^\s\n]+)\s+(?:pass|password|pwd)\s*[:=]\s*([^\s\n]{4,})',
    'password_assignment': r'(?i)(?:password|passwd|pwd|pass)\s*[:=]\s*["\']?([^\s\n"\']{4,})["\']?',
    'api_key': r'(?i)(?:api[_-]?key|apikey|access[_-]?key)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?',
    'api_token': r'(?i)(?:api[_-]?token|access[_-]?token|auth[_-]?token)\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{20,})["\']?',
    'bearer_token': r'(?i)Bearer\s+([a-zA-Z0-9_\-\.]{20,})',
    'basic_auth': r'(?i)Authorization:\s*Basic\s+([a-zA-Z0-9+/=]+)',
    'database_url': r'(?i)(?:mysql|postgresql|mongodb|redis)://([^:]+):([^@]+)@([^/\s]+)',
    'ftp_credentials': r'(?i)ftp://([^:]+):([^@]+)@([^\s/]+)',
    'ssh_key': r'-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----',
    'aws_key': r'(?i)(?:AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}',
    'aws_secret': r'(?i)aws[_-]?secret[_-]?(?:access[_-]?)?key["\']?\s*[:=]\s*["\']?([a-zA-Z0-9/+=]{40})["\']?',
    'github_token': r'(?i)(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,}',
    'slack_token': r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,}',
    'stripe_key': r'(?i)(?:sk|pk)_(?:live|test)_[a-zA-Z0-9]{24,}',
    'jwt_token': r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
    'google_api': r'AIza[0-9A-Za-z_\-]{35}',
    'password_hash_md5': r'(?i)(?:password|passwd|pwd)["\']?\s*[:=]\s*["\']?([a-fA-F0-9]{32})["\']?',
    'password_hash_sha256': r'(?i)(?:password|passwd|pwd)["\']?\s*[:=]\s*["\']?([a-fA-F0-9]{64})["\']?',
    'connection_string': r'(?i)(?:Server|Data Source)\s*=\s*([^;]+);\s*(?:User Id|UID)\s*=\s*([^;]+);\s*(?:Password|PWD)\s*=\s*([^;]+)',
    'smtp_credentials': r'(?i)smtp://([^:]+):([^@]+)@([^\s:]+)',
    'url_with_password': r'(https?://[^:]+):([^@]+)@([^\s]+)',
    'env_secret': r'(?i)(?:SECRET|TOKEN|KEY|PASSWORD)=["\']?([^\s"\']{8,})["\']?',
    'private_key_var': r'(?i)(?:private[_-]?key|secret[_-]?key)\s*[:=]\s*["\']([^\'"]{20,})["\']',
}

SECURITY_WARNING = """
⚠️ ВАЖНОЕ ПРЕДУПРЕЖДЕНИЕ О БЕЗОПАСНОСТИ ⚠️

Этот инструмент предназначен ТОЛЬКО для:
• Тестирования безопасности собственных систем
• Анализа уязвимостей с явным разрешением владельца
• Обучения и исследований в контролируемой среде

ЗАПРЕЩАЕТСЯ использовать для:
✗ Несанкционированного доступа к чужим системам
✗ Взлома или кражи данных
✗ Любой незаконной деятельности

Использование инструмента для несанкционированного доступа
является НАРУШЕНИЕМ ЗАКОНА и может повлечь уголовную ответственность.

Вы несете полную ответственность за использование этого инструмента.
"""

class SecurityScannerPRO:
    def __init__(self):
        self.root = tb.Window(themename="cyborg")
        self.root.title("🔍 Security Scanner PRO - Professional Vulnerability Analysis")
        self.root.geometry("1400x900")
        self.root.minsize(1200, 800)
        
        # Глобальные переменные интерфейса
        self.log_text = None
        self.stats_text = None
        self.results_tree = None
        self.url_entry = None
        self.depth_entry = None
        self.progress_var = None
        self.status_label = None
        
        # Настройки
        self.settings = {
            "max_depth": 3,
            "timeout": 10,
            "user_agent": "SecurityScannerPRO/1.0",
            "enable_advanced": True,
            "check_headers": True,
            "download_files": False,
            "domain_restriction": True
        }
        
        self.init_ui()
        
    def init_ui(self):
        # Показываем предупреждение
        if not self.show_warning():
            self.root.destroy()
            return
            
        # Главный контейнер
        main_container = tb.Frame(self.root)
        main_container.pack(fill=BOTH, expand=True, padx=10, pady=5)
        
        # Верхняя панель с заголовком
        self.create_header(main_container)
        
        # Создаем вкладки
        self.notebook = tb.Notebook(main_container)
        self.notebook.pack(fill=BOTH, expand=True, pady=(10, 0))
        
        # Инициализируем вкладки
        self.init_scanner_tab()
        self.init_settings_tab()
        self.init_logs_tab()
        self.init_results_tab()
        
        # Статус бар
        self.create_status_bar()
        
    def create_header(self, parent):
        header_frame = tb.LabelFrame(parent, text="Security Scanner PRO", bootstyle="danger")
        header_frame.pack(fill=X, pady=(0, 10))
        
        title = tb.Label(header_frame, 
                        text="🔍 PROFESSIONAL SECURITY SCANNER 🔍", 
                        font=("Arial", 18, "bold"),
                        bootstyle="danger")
        title.pack(pady=5)
        
        subtitle = tb.Label(header_frame, 
                           text="⚠️ AUTHORIZED TESTING ONLY - ETHICAL HACKING TOOLS ⚠️", 
                           font=("Arial", 10),
                           bootstyle="warning")
        subtitle.pack(pady=(0, 5))
        
    def create_status_bar(self):
        status_frame = tb.Frame(self.root)
        status_frame.pack(fill=X, side=BOTTOM, padx=5, pady=5)
        
        self.status_label = tb.Label(status_frame, text="🟢 Ready to scan", bootstyle="success")
        self.status_label.pack(side=LEFT)
        
        self.progress_var = tb.DoubleVar()
        progress_bar = tb.Progressbar(status_frame, variable=self.progress_var, mode='indeterminate')
        progress_bar.pack(side=RIGHT, padx=(10, 0))
        
    def init_scanner_tab(self):
        scanner_frame = tb.Frame(self.notebook)
        self.notebook.add(scanner_frame, text="🔍 Scanner")
        
        # Левая панель - настройки сканирования
        left_panel = tb.Frame(scanner_frame)
        left_panel.pack(side=LEFT, fill=Y, padx=(0, 10))
        
        # Настройки URL
        url_frame = tb.LabelFrame(left_panel, text="Target Configuration", bootstyle="primary")
        url_frame.pack(fill=X, pady=(0, 10))
        
        tb.Label(url_frame, text="Target URL:").pack(anchor=W, padx=5, pady=2)
        self.url_entry = tb.Entry(url_frame, width=40, font=("Arial", 10))
        self.url_entry.pack(padx=5, pady=2)
        self.url_entry.insert(0, "https://")
        
        tb.Label(url_frame, text="Scan Depth:").pack(anchor=W, padx=5, pady=2)
        self.depth_entry = tb.Entry(url_frame, width=10, font=("Arial", 10))
        self.depth_entry.pack(padx=5, pady=2)
        self.depth_entry.insert(0, str(self.settings["max_depth"]))
        
        # Опции сканирования
        options_frame = tb.LabelFrame(left_panel, text="Scan Options", bootstyle="info")
        options_frame.pack(fill=X, pady=(0, 10))
        
        self.var_emails = tb.BooleanVar(value=True)
        self.var_phones = tb.BooleanVar(value=True)
        self.var_files = tb.BooleanVar(value=True)
        self.var_credentials = tb.BooleanVar(value=True)
        self.var_advanced = tb.BooleanVar(value=self.settings["enable_advanced"])
        self.var_headers = tb.BooleanVar(value=self.settings["check_headers"])
        self.var_download = tb.BooleanVar(value=self.settings["download_files"])
        self.var_restriction = tb.BooleanVar(value=self.settings["domain_restriction"])
        
        tb.Checkbutton(options_frame, text="📧 Extract Emails", variable=self.var_emails).pack(anchor=W, padx=5, pady=2)
        tb.Checkbutton(options_frame, text="☎️ Extract Phones", variable=self.var_phones).pack(anchor=W, padx=5, pady=2)
        tb.Checkbutton(options_frame, text="📄 Find Files", variable=self.var_files).pack(anchor=W, padx=5, pady=2)
        tb.Checkbutton(options_frame, text="🔐 Find Credentials", variable=self.var_credentials).pack(anchor=W, padx=5, pady=2)
        tb.Checkbutton(options_frame, text="🚀 Advanced Patterns", variable=self.var_advanced).pack(anchor=W, padx=5, pady=2)
        tb.Checkbutton(options_frame, text="🛡️ Check Headers", variable=self.var_headers).pack(anchor=W, padx=5, pady=2)
        tb.Checkbutton(options_frame, text="⬇️ Download Files", variable=self.var_download).pack(anchor=W, padx=5, pady=2)
        tb.Checkbutton(options_frame, text="🔒 Domain Restriction", variable=self.var_restriction).pack(anchor=W, padx=5, pady=2)
        
        # Кнопки управления
        buttons_frame = tb.Frame(left_panel)
        buttons_frame.pack(fill=X, pady=10)
        
        self.btn_scan = tb.Button(buttons_frame, text="▶️ START SCAN", 
                                 command=self.start_scan_thread, 
                                 bootstyle="success",
                                 width=20)
        self.btn_scan.pack(pady=2)
        
        self.btn_stop = tb.Button(buttons_frame, text="⏹️ STOP", 
                                 command=self.stop_scan, 
                                 bootstyle="danger",
                                 width=20,
                                 state=DISABLED)
        self.btn_stop.pack(pady=2)
        
        tb.Button(buttons_frame, text="💾 SAVE RESULTS", 
                 command=self.save_results, 
                 bootstyle="primary",
                 width=20).pack(pady=2)
        
        tb.Button(buttons_frame, text="📊 EXPORT PDF", 
                 command=self.export_pdf, 
                 bootstyle="info",
                 width=20).pack(pady=2)
        
        tb.Button(buttons_frame, text="📈 SHOW GRAPH", 
                 command=self.show_graph, 
                 bootstyle="secondary",
                 width=20).pack(pady=2)
        
        # Правая панель - статистика
        right_panel = tb.Frame(scanner_frame)
        right_panel.pack(side=RIGHT, fill=BOTH, expand=True)
        
        stats_frame = tb.LabelFrame(right_panel, text="📊 Real-time Statistics", bootstyle="primary")
        stats_frame.pack(fill=BOTH, expand=True)
        
        self.stats_text = tb.Text(stats_frame, height=15, width=60, font=("Courier", 10))
        self.stats_text.pack(padx=5, pady=5, fill=BOTH, expand=True)
        self.stats_text.config(state=DISABLED)
        
    def init_settings_tab(self):
        settings_frame = tb.Frame(self.notebook)
        self.notebook.add(settings_frame, text="⚙️ Settings")
        
        # Настройки сканера
        scanner_settings = tb.LabelFrame(settings_frame, text="Scanner Settings", bootstyle="primary")
        scanner_settings.pack(fill=X, padx=10, pady=10)
        
        tb.Label(scanner_settings, text="Max Depth:").grid(row=0, column=0, sticky=W, padx=5, pady=5)
        self.max_depth_entry = tb.Entry(scanner_settings, width=20)
        self.max_depth_entry.grid(row=0, column=1, padx=5, pady=5)
        self.max_depth_entry.insert(0, str(self.settings["max_depth"]))
        
        tb.Label(scanner_settings, text="Timeout (sec):").grid(row=1, column=0, sticky=W, padx=5, pady=5)
        self.timeout_entry = tb.Entry(scanner_settings, width=20)
        self.timeout_entry.grid(row=1, column=1, padx=5, pady=5)
        self.timeout_entry.insert(0, str(self.settings["timeout"]))
        
        tb.Label(scanner_settings, text="User Agent:").grid(row=2, column=0, sticky=W, padx=5, pady=5)
        self.user_agent_entry = tb.Entry(scanner_settings, width=40)
        self.user_agent_entry.grid(row=2, column=1, padx=5, pady=5)
        self.user_agent_entry.insert(0, self.settings["user_agent"])
        
        # Кнопка сохранения настроек
        tb.Button(scanner_settings, text="💾 Save Settings", 
                 command=self.save_settings,
                 bootstyle="success").grid(row=3, column=0, columnspan=2, pady=10)
        
    def init_logs_tab(self):
        logs_frame = tb.Frame(self.notebook)
        self.notebook.add(logs_frame, text="📝 Logs")
        
        # Панель логов
        logs_container = tb.LabelFrame(logs_frame, text="Scan Logs", bootstyle="info")
        logs_container.pack(fill=BOTH, expand=True, padx=10, pady=10)
        
        # Кнопки управления логами
        log_buttons = tb.Frame(logs_container)
        log_buttons.pack(fill=X, padx=5, pady=5)
        
        tb.Button(log_buttons, text="🗑️ Clear Logs", 
                 command=self.clear_logs,
                 bootstyle="danger").pack(side=LEFT, padx=2)
        
        tb.Button(log_buttons, text="💾 Export Logs", 
                 command=self.export_logs,
                 bootstyle="primary").pack(side=LEFT, padx=2)
        
        # Текст логов
        self.log_text = tb.Text(logs_container, height=30, width=100, font=("Courier", 9))
        self.log_text.pack(padx=5, pady=5, fill=BOTH, expand=True)
        
        # Полоса прокрутки
        scrollbar = tb.Scrollbar(self.log_text)
        scrollbar.pack(side=RIGHT, fill=Y)
        self.log_text.config(yscrollcommand=scrollbar.set)
        scrollbar.config(command=self.log_text.yview)
        
    def init_results_tab(self):
        results_frame = tb.Frame(self.notebook)
        self.notebook.add(results_frame, text="📈 Results")
        
        # Контейнер для результатов
        results_container = tb.Frame(results_frame)
        results_container.pack(fill=BOTH, expand=True, padx=10, pady=10)
        
        # Верхняя панель с кнопками
        results_buttons = tb.Frame(results_container)
        results_buttons.pack(fill=X, pady=(0, 10))
        
        tb.Button(results_buttons, text="🔄 Refresh", 
                 command=self.refresh_results,
                 bootstyle="info").pack(side=LEFT, padx=2)
        
        tb.Button(results_buttons, text="📊 Show Charts", 
                 command=self.show_graph,
                 bootstyle="primary").pack(side=LEFT, padx=2)
        
        tb.Button(results_buttons, text="📄 Export PDF", 
                 command=self.export_pdf,
                 bootstyle="success").pack(side=LEFT, padx=2)
        
        # Таблица результатов
        results_table_frame = tb.LabelFrame(results_container, text="Detailed Results", bootstyle="primary")
        results_table_frame.pack(fill=BOTH, expand=True)
        
        # Создаем Treeview для результатов
        columns = ("Type", "Count", "Details")
        self.results_tree = tb.Treeview(results_table_frame, columns=columns, show="tree headings", height=15)
        
        # Заголовки колонок
        self.results_tree.heading("#0", text="Category")
        self.results_tree.heading("Type", text="Type")
        self.results_tree.heading("Count", text="Count")
        self.results_tree.heading("Details", text="Sample Data")
        
        # Ширина колонок
        self.results_tree.column("#0", width=200)
        self.results_tree.column("Type", width=150)
        self.results_tree.column("Count", width=80)
        self.results_tree.column("Details", width=400)
        
        # Добавляем полосу прокрутки
        tree_scroll = tb.Scrollbar(results_table_frame, orient=VERTICAL, command=self.results_tree.yview)
        self.results_tree.configure(yscrollcommand=tree_scroll.set)
        
        self.results_tree.pack(side=LEFT, fill=BOTH, expand=True, padx=5, pady=5)
        tree_scroll.pack(side=RIGHT, fill=Y, pady=5)
        
    def show_warning(self):
        return messagebox.askokcancel(
            "🔒 SECURITY WARNING 🔒",
            SECURITY_WARNING + "\n\nDo you understand and agree to these terms?"
        )
        
    def log_message(self, message, level="INFO"):
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        # Цветовая индикация уровней
        if self.log_text:
            if level == "ERROR":
                self.log_text.insert(tk.END, f"[{timestamp}] 🔴 {message}\n", "error")
            elif level == "WARNING":
                self.log_text.insert(tk.END, f"[{timestamp}] 🟡 {message}\n", "warning")
            elif level == "SUCCESS":
                self.log_text.insert(tk.END, f"[{timestamp}] 🟢 {message}\n", "success")
            else:
                self.log_text.insert(tk.END, f"[{timestamp}] 🔵 {message}\n", "info")
            
            self.log_text.see(tk.END)
            
        # Обновляем статус
        if level == "ERROR":
            self.status_label.config(text="🔴 Error occurred", bootstyle="danger")
        elif level == "WARNING":
            self.status_label.config(text="🟡 Warning", bootstyle="warning")
        elif level == "SUCCESS":
            self.status_label.config(text="🟢 Operation successful", bootstyle="success")
        else:
            self.status_label.config(text="🔵 Processing...", bootstyle="info")
            
    def clear_logs(self):
        if self.log_text:
            self.log_text.delete(1.0, tk.END)
        self.log_message("Logs cleared", "INFO")
        
    def export_logs(self):
        if not self.log_text:
            return
            
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            initialfile=f"scan_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        )
        
        if filename:
            try:
                with open(filename, "w", encoding="utf-8") as f:
                    f.write(self.log_text.get(1.0, tk.END))
                self.log_message(f"Logs exported to {filename}", "SUCCESS")
                messagebox.showinfo("Success", f"Logs exported to:\n{filename}")
            except Exception as e:
                self.log_message(f"Error exporting logs: {e}", "ERROR")
                messagebox.showerror("Error", f"Failed to export logs:\n{e}")
                
    def save_settings(self):
        try:
            self.settings["max_depth"] = int(self.max_depth_entry.get())
            self.settings["timeout"] = int(self.timeout_entry.get())
            self.settings["user_agent"] = self.user_agent_entry.get()
            
            messagebox.showinfo("Success", "Settings saved successfully!")
            self.log_message("Settings updated", "SUCCESS")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save settings:\n{e}")
            self.log_message(f"Error saving settings: {e}", "ERROR")
            
    def update_stats(self):
        if not self.stats_text:
            return
            
        total_credentials = sum(len(v) for v in scan_results['credentials'].values())
        total_advanced = sum(len(v) for v in scan_results['advanced_patterns'].values())
        
        stats_text = f"""
╔══════════════════════════════════════════════════════════════╗
║                📊 SECURITY SCAN STATISTICS                  ║
╠══════════════════════════════════════════════════════════════╣
║ 📧 Email Addresses:     {len(scan_results['emails']):>20} ║
║ ☎️ Phone Numbers:       {len(scan_results['phones']):>20} ║
║ 📄 Files Found:         {len(scan_results['files']):>20} ║
║ 🔐 Basic Credentials:   {total_credentials:>20} ║
║ 🚀 Advanced Patterns:   {total_advanced:>20} ║
║ 🛡️ Security Headers:    {len(scan_results['security_headers']):>20} ║
║ 🔗 Pages Scanned:       {scan_stats['scanned_pages']:>20} ║
║ ⚠️ Vulnerabilities:     {scan_stats['found_vulnerabilities']:>20} ║
╠══════════════════════════════════════════════════════════════╣
║ 💰 TOTAL FINDINGS:      {len(scan_results['emails']) + len(scan_results['phones']) + len(scan_results['files']) + total_credentials + total_advanced:>20} ║
╚══════════════════════════════════════════════════════════════╝

🔐 DETAILED CREDENTIALS BREAKDOWN:
"""
        
        for pattern_name, matches in scan_results['credentials'].items():
            if matches:
                stats_text += f"   • {pattern_name}: {len(matches)}\n"
                
        for pattern_name, matches in scan_results['advanced_patterns'].items():
            if matches:
                stats_text += f"   • {pattern_name}: {len(matches)}\n"
                
        stats_text += f"\n🛡️ SECURITY HEADLERS STATUS:\n"
        for header, status in scan_results['security_headers'].items():
            if status == "Missing":
                stats_text += f"   ⚠️ {header}: {status}\n"
            else:
                stats_text += f"   ✅ {header}: {status}\n"
                
        self.stats_text.config(state=NORMAL)
        self.stats_text.delete(1.0, tk.END)
        self.stats_text.insert(1.0, stats_text)
        self.stats_text.config(state=DISABLED)
        
    def refresh_results(self):
        if not self.results_tree:
            return
            
        # Очищаем дерево
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
            
        # Добавляем email
        if scan_results['emails']:
            email_node = self.results_tree.insert("", "end", text="📧 Email Addresses", values=("Emails", len(scan_results['emails']), ""))
            for i, email in enumerate(list(scan_results['emails'])[:5]):
                self.results_tree.insert(email_node, "end", text=f"Email {i+1}", values=("Email", "", email))
                
        # Добавляем телефоны
        if scan_results['phones']:
            phone_node = self.results_tree.insert("", "end", text="☎️ Phone Numbers", values=("Phones", len(scan_results['phones']), ""))
            for i, phone in enumerate(list(scan_results['phones'])[:5]):
                self.results_tree.insert(phone_node, "end", text=f"Phone {i+1}", values=("Phone", "", phone))
                
        # Добавляем файлы
        if scan_results['files']:
            file_node = self.results_tree.insert("", "end", text="📄 Files", values=("Files", len(scan_results['files']), ""))
            for i, file_url in enumerate(scan_results['files'][:5]):
                filename = file_url.split("/")[-1]
                self.results_tree.insert(file_node, "end", text=f"File {i+1}", values=("File", "", filename))
                
        # Добавляем учетные данные
        if scan_results['credentials']:
            cred_node = self.results_tree.insert("", "end", text="🔐 Basic Credentials", values=("Credentials", sum(len(v) for v in scan_results['credentials'].values()), ""))
            for pattern_name, matches in scan_results['credentials'].items():
                if matches:
                    pattern_node = self.results_tree.insert(cred_node, "end", text=f"  {pattern_name}", values=(pattern_name, len(matches), ""))
                    for i, match in enumerate(matches[:3]):
                        sample = str(match)[:50] + "..." if len(str(match)) > 50 else str(match)
                        self.results_tree.insert(pattern_node, "end", text=f"    Sample {i+1}", values=("Match", "", sample))
                        
        # Добавляем продвинутые паттерны
        if scan_results['advanced_patterns']:
            advanced_node = self.results_tree.insert("", "end", text="🚀 Advanced Patterns", values=("Advanced", sum(len(v) for v in scan_results['advanced_patterns'].values()), ""))
            for pattern_name, matches in scan_results['advanced_patterns'].items():
                if matches:
                    pattern_node = self.results_tree.insert(advanced_node, "end", text=f"  {pattern_name}", values=(pattern_name, len(matches), ""))
                    for i, match in enumerate(matches[:3]):
                        sample = str(match)[:50] + "..." if len(str(match)) > 50 else str(match)
                        self.results_tree.insert(pattern_node, "end", text=f"    Sample {i+1}", values=("Match", "", sample))
                        
    def is_same_domain(self, start_url, new_url):
        try:
            return urlparse(start_url).netloc == urlparse(new_url).netloc
        except:
            return False
            
    def check_robots_txt(self, url):
        robots_url = urljoin(url, "/robots.txt")
        try:
            response = requests.get(robots_url, timeout=6, headers={'User-Agent': self.settings['user_agent']})
            if response.status_code == 200:
                scan_results['robots_txt'] = response.text
                self.log_message("✅ robots.txt found and analyzed", "SUCCESS")
                return response.text
            else:
                self.log_message("⚠️ robots.txt not found", "WARNING")
        except Exception as e:
            self.log_message(f"❌ Error checking robots.txt: {e}", "ERROR")
        return None
        
    def check_security_headers(self, url):
        try:
            response = requests.get(url, timeout=5, headers={'User-Agent': self.settings['user_agent']})
            headers = response.headers
            
            findings = {}
            required_headers = [
                "Content-Security-Policy",
                "X-Frame-Options", 
                "X-Content-Type-Options",
                "Strict-Transport-Security",
                "X-XSS-Protection",
                "Referrer-Policy"
            ]
            
            for header in required_headers:
                if header in headers:
                    findings[header] = "OK"
                else:
                    findings[header] = "Missing"
                    scan_stats['found_vulnerabilities'] += 1
                    
            scan_results['security_headers'] = findings
            
            # Анализ серверной информации
            if "Server" in headers:
                scan_results['server_info']['Server'] = headers["Server"]
                if any(version in headers["Server"] for version in ["Apache/2.2", "Apache/2.4.29", "nginx/1.14"]):
                    findings['Outdated Server'] = "Warning"
                    scan_stats['found_vulnerabilities'] += 1
                    
            if "X-Powered-By" in headers:
                scan_results['server_info']['X-Powered-By'] = headers["X-Powered-By"]
                findings['Technology Disclosure'] = "Warning"
                scan_stats['found_vulnerabilities'] += 1
                
            return findings
            
        except Exception as e:
            self.log_message(f"❌ Error checking security headers: {e}", "ERROR")
            return {}
            
    def extract_advanced_patterns(self, text):
        results = {}
        for pattern_name, pattern in ADVANCED_PATTERNS.items():
            matches = re.findall(pattern, text)
            if matches:
                if pattern_name not in results:
                    results[pattern_name] = []
                for match in matches:
                    if isinstance(match, tuple):
                        results[pattern_name].append(match)
                    else:
                        results[pattern_name].append(match)
                        
        return results
        
    def extract_passwords(self, text):
        results = {}
        for pattern_name, pattern in PASSWORD_PATTERNS.items():
            matches = re.findall(pattern, text)
            if matches:
                if pattern_name not in results:
                    results[pattern_name] = []
                for match in matches:
                    if isinstance(match, tuple):
                        results[pattern_name].append(match)
                    else:
                        results[pattern_name].append(match)
        return results
        
    def start_scan_thread(self):
        thread = threading.Thread(target=self.scan_url)
        thread.daemon = True
        thread.start()
        
    def stop_scan(self):
        global scan_active
        scan_active = False
        self.log_message("⏹️ Scan stopping...", "WARNING")
        self.btn_scan.config(state=NORMAL)
        self.btn_stop.config(state=DISABLED)
        
    def scan_url(self):
        global scan_active, scan_results, scan_stats
        
        url = self.url_entry.get().strip()
        if not url.startswith("http"):
            messagebox.showerror("Error", "Please enter full URL including http:// or https://")
            return
            
        try:
            depth = int(self.depth_entry.get())
            if depth < 1:
                raise ValueError()
        except ValueError:
            messagebox.showerror("Error", "Scan depth must be a positive integer")
            return
            
        scan_active = True
        scan_stats['scan_time'] = time.time()
        self.btn_scan.config(state=DISABLED)
        self.btn_stop.config(state=NORMAL)
        
        # Получаем настройки
        save_emails = self.var_emails.get()
        save_phones = self.var_phones.get()
        save_files = self.var_files.get()
        save_credentials = self.var_credentials.get()
        save_advanced = self.var_advanced.get()
        check_headers = self.var_headers.get()
        download_files = self.var_download.get()
        domain_restriction = self.var_restriction.get()
        
        # Сбрасываем результаты
        scan_results = {
            "emails": set(),
            "phones": set(),
            "files": [],
            "credentials": {},
            "security_headers": {},
            "server_info": {},
            "robots_txt": "",
            "advanced_patterns": {}
        }
        scan_stats = {
            "scanned_pages": 0,
            "found_vulnerabilities": 0,
            "scan_time": time.time()
        }
        
        self.log_message(f"🚀 Starting security scan of {url}", "SUCCESS")
        self.log_message(f"📊 Scan configuration: Depth={depth}, Domain Restriction={domain_restriction}", "INFO")
        
        # Проверяем robots.txt
        if domain_restriction:
            self.check_robots_txt(url)
            
        # Проверяем заголовки безопасности
        if check_headers:
            self.check_security_headers(url)
            
        try:
            response = requests.get(url, timeout=self.settings['timeout'], headers={'User-Agent': self.settings['user_agent']})
            soup = BeautifulSoup(response.text, "html.parser")
        except Exception as e:
            self.log_message(f"❌ Failed to load page: {e}", "ERROR")
            scan_active = False
            self.btn_scan.config(state=NORMAL)
            self.btn_stop.config(state=DISABLED)
            return
            
        self.scan_page(url, soup, save_emails, save_phones, save_files, save_credentials, save_advanced, download_files, domain_restriction)
        
        # Рекурсивное сканирование
        if depth > 1 and scan_active:
            self.scan_depth(url, soup, depth, save_emails, save_phones, save_files, save_credentials, save_advanced, download_files, domain_restriction)
            
        if scan_active:
            self.log_message("✅ Scan completed successfully!", "SUCCESS")
            scan_stats['scan_time'] = time.time() - scan_stats['scan_time']
            self.log_message(f"⏱️ Total scan time: {scan_stats['scan_time']:.2f} seconds", "INFO")
        else:
            self.log_message("⛔ Scan stopped by user", "WARNING")
            
        self.update_stats()
        self.refresh_results()
        
        scan_active = False
        self.btn_scan.config(state=NORMAL)
        self.btn_stop.config(state=DISABLED)
        
    def scan_page(self, url, soup, save_emails, save_phones, save_files, save_credentials, save_advanced, download_files, domain_restriction):
        global scan_active, scan_results, scan_stats
        
        if not scan_active:
            return
            
        scan_stats['scanned_pages'] += 1
        self.log_message(f"🔍 Scanning page: {url}", "INFO")
        
        text = soup.get_text(" ")
        html_content = str(soup)
        
        # Извлекаем email
        if save_emails:
            emails = set(re.findall(r'[\w\.-]+@[\w\.-]+\.\w+', text))
            scan_results["emails"].update(emails)
            if emails:
                self.log_message(f"📧 Found {len(emails)} email addresses", "SUCCESS")
                
        # Извлекаем телефоны
        if save_phones:
            phones = set(re.findall(r'(\+?\d[\d\-\s]{7,}\d)', text))
            scan_results["phones"].update(phones)
            if phones:
                self.log_message(f"☎️ Found {len(phones)} phone numbers", "SUCCESS")
                
        # Ищем файлы
        if save_files:
            files = []
            for link in soup.find_all("a"):
                href = link.get("href")
                if href:
                    file_extensions = ["pdf", "doc", "docx", "xls", "xlsx", "zip", "rar", "txt", "sql", "config", "ini", "env", "key", "pem", "json", "xml"]
                    for ext in file_extensions:
                        if href.lower().endswith(ext):
                            file_url = urljoin(url, href)
                            if not domain_restriction or self.is_same_domain(self.url_entry.get(), file_url):
                                files.append(file_url)
                                break
                                
            scan_results["files"].extend(files)
            if files:
                self.log_message(f"📄 Found {len(files)} files", "SUCCESS")
                
            if download_files and files:
                self.log_message(f"⬇️ Downloading {len(files)} files...", "INFO")
                self.download_files(files, "downloaded_files")
                
        # Извлекаем учетные данные
        if save_credentials:
            credentials_found = self.extract_passwords(text + "\n" + html_content)
            for pattern_name, matches in credentials_found.items():
                if matches:
                    if pattern_name not in scan_results["credentials"]:
                        scan_results["credentials"][pattern_name] = []
                    scan_results["credentials"][pattern_name].extend(matches)
                    scan_stats['found_vulnerabilities'] += len(matches)
                    self.log_message(f"🔐 {pattern_name}: found {len(matches)} matches", "WARNING")
                    
        # Продвинутые паттерны
        if save_advanced:
            advanced_found = self.extract_advanced_patterns(text + "\n" + html_content)
            for pattern_name, matches in advanced_found.items():
                if matches:
                    if pattern_name not in scan_results["advanced_patterns"]:
                        scan_results["advanced_patterns"][pattern_name] = []
                    scan_results["advanced_patterns"][pattern_name].extend(matches)
                    scan_stats['found_vulnerabilities'] += len(matches)
                    self.log_message(f"🚀 {pattern_name}: found {len(matches)} matches", "WARNING")
                    
        self.update_stats()
        
    def scan_depth(self, url, soup, depth, save_emails, save_phones, save_files, save_credentials, save_advanced, download_files, domain_restriction):
        global scan_active
        
        links_to_scan = [url]
        scanned_urls = set()
        
        for level in range(depth - 1):
            if not scan_active:
                break
                
            self.log_message(f"📍 Scanning level {level + 1}", "INFO")
            new_links = []
            
            for link in links_to_scan:
                if not scan_active:
                    break
                    
                if link not in scanned_urls:
                    scanned_urls.add(link)
                    try:
                        response = requests.get(link, timeout=self.settings['timeout'], headers={'User-Agent': self.settings['user_agent']})
                        soup = BeautifulSoup(response.text, "html.parser")
                        self.scan_page(link, soup, save_emails, save_phones, save_files, save_credentials, save_advanced, download_files, domain_restriction)
                        
                        for anchor in soup.find_all("a"):
                            href = anchor.get("href")
                            if href and isinstance(href, str):
                                full_url = urljoin(link, href)
                                if full_url.startswith("http"):
                                    if not domain_restriction or self.is_same_domain(self.url_entry.get(), full_url):
                                        if full_url not in scanned_urls:
                                            new_links.append(full_url)
                                            
                    except Exception as e:
                        self.log_message(f"⚠️ Error scanning {link}: {e}", "ERROR")
                        
            links_to_scan = new_links
            
    def download_files(self, files, folder):
        os.makedirs(folder, exist_ok=True)
        for i, file_url in enumerate(files):
            if not scan_active:
                break
            try:
                filename = os.path.join(folder, file_url.split("/")[-1])
                if not os.path.exists(filename):
                    response = requests.get(file_url, timeout=10, headers={'User-Agent': self.settings['user_agent']})
                    with open(filename, "wb") as f:
                        f.write(response.content)
                    self.log_message(f"📁 File downloaded: {filename}", "SUCCESS")
                else:
                    self.log_message(f"📁 File already exists: {filename}", "INFO")
            except Exception as e:
                self.log_message(f"❌ Error downloading {file_url}: {e}", "ERROR")
                
    def save_results(self):
        global scan_results
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        folder_name = f"security_scan_results_{timestamp}"
        folder_path = os.path.join(os.getcwd(), folder_name)
        
        try:
            os.makedirs(folder_path, exist_ok=True)
            self.log_message(f"📁 Created folder: {folder_name}", "SUCCESS")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to create folder:\n{e}")
            return
            
        saved_count = 0
        
        # Сохраняем email
        if scan_results["emails"]:
            emails_folder = os.path.join(folder_path, "emails")
            os.makedirs(emails_folder, exist_ok=True)
            for idx, email in enumerate(sorted(scan_results["emails"]), 1):
                try:
                    with open(os.path.join(emails_folder, f"email_{idx}.txt"), "w", encoding="utf-8") as f:
                        f.write(email)
                    saved_count += 1
                except Exception as e:
                    self.log_message(f"❌ Error saving email {idx}: {e}", "ERROR")
            self.log_message(f"✅ Saved {len(scan_results['emails'])} email addresses", "SUCCESS")
            
        # Сохраняем телефоны
        if scan_results["phones"]:
            phones_folder = os.path.join(folder_path, "phones")
            os.makedirs(phones_folder, exist_ok=True)
            for idx, phone in enumerate(sorted(scan_results["phones"]), 1):
                try:
                    with open(os.path.join(phones_folder, f"phone_{idx}.txt"), "w", encoding="utf-8") as f:
                        f.write(phone)
                    saved_count += 1
                except Exception as e:
                    self.log_message(f"❌ Error saving phone {idx}: {e}", "ERROR")
            self.log_message(f"✅ Saved {len(scan_results['phones'])} phone numbers", "SUCCESS")
            
        # Сохраняем файлы
        if scan_results["files"]:
            files_folder = os.path.join(folder_path, "files")
            os.makedirs(files_folder, exist_ok=True)
            for idx, file_url in enumerate(scan_results["files"], 1):
                try:
                    with open(os.path.join(files_folder, f"file_{idx}.txt"), "w", encoding="utf-8") as f:
                        f.write(file_url)
                    saved_count += 1
                except Exception as e:
                    self.log_message(f"❌ Error saving file {idx}: {e}", "ERROR")
            self.log_message(f"✅ Saved {len(scan_results['files'])} file links", "SUCCESS")
            
        # Сохраняем учетные данные
        if scan_results["credentials"]:
            credentials_folder = os.path.join(folder_path, "credentials")
            os.makedirs(credentials_folder, exist_ok=True)
            
            for pattern_name, matches in scan_results["credentials"].items():
                if matches:
                    pattern_folder = os.path.join(credentials_folder, pattern_name)
                    os.makedirs(pattern_folder, exist_ok=True)
                    
                    for idx, match in enumerate(matches, 1):
                        try:
                            formatted = self.format_credential(pattern_name, match)
                            with open(os.path.join(pattern_folder, f"{pattern_name}_{idx}.txt"), "w", encoding="utf-8") as f:
                                f.write(formatted)
                            saved_count += 1
                        except Exception as e:
                            self.log_message(f"❌ Error saving {pattern_name} {idx}: {e}", "ERROR")
                            
            total_creds = sum(len(v) for v in scan_results["credentials"].values())
            self.log_message(f"✅ Saved {total_creds} credentials", "SUCCESS")
            
        # Сохраняем продвинутые паттерны
        if scan_results["advanced_patterns"]:
            advanced_folder = os.path.join(folder_path, "advanced_patterns")
            os.makedirs(advanced_folder, exist_ok=True)
            
            for pattern_name, matches in scan_results["advanced_patterns"].items():
                if matches:
                    pattern_folder = os.path.join(advanced_folder, pattern_name)
                    os.makedirs(pattern_folder, exist_ok=True)
                    
                    for idx, match in enumerate(matches, 1):
                        try:
                            with open(os.path.join(pattern_folder, f"{pattern_name}_{idx}.txt"), "w", encoding="utf-8") as f:
                                f.write(str(match))
                            saved_count += 1
                        except Exception as e:
                            self.log_message(f"❌ Error saving advanced {pattern_name} {idx}: {e}", "ERROR")
                            
            total_advanced = sum(len(v) for v in scan_results["advanced_patterns"].values())
            self.log_message(f"✅ Saved {total_advanced} advanced pattern matches", "SUCCESS")
            
        # Сохраняем заголовки безопасности
        if scan_results["security_headers"]:
            try:
                with open(os.path.join(folder_path, "security_headers.txt"), "w", encoding="utf-8") as f:
                    f.write("SECURITY HEADLERS ANALYSIS\n")
                    f.write("="*50 + "\n\n")
                    for header, status in scan_results["security_headers"].items():
                        f.write(f"{header}: {status}\n")
                saved_count += 1
                self.log_message("✅ Saved security headers analysis", "SUCCESS")
            except Exception as e:
                self.log_message(f"❌ Error saving security headers: {e}", "ERROR")
                
        # Сохраняем robots.txt
        if scan_results["robots_txt"]:
            try:
                with open(os.path.join(folder_path, "robots.txt"), "w", encoding="utf-8") as f:
                    f.write(scan_results["robots_txt"])
                saved_count += 1
                self.log_message("✅ Saved robots.txt", "SUCCESS")
            except Exception as e:
                self.log_message(f"❌ Error saving robots.txt: {e}", "ERROR")
                
        # Создаем итоговый файл
        summary_file = os.path.join(folder_path, "SECURITY_SCAN_SUMMARY.txt")
        try:
            with open(summary_file, "w", encoding="utf-8") as f:
                f.write("="*80 + "\n")
                f.write("SECURITY SCANNER PRO - SCAN SUMMARY REPORT\n")
                f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Target: {self.url_entry.get()}\n")
                f.write(f"Scan Time: {scan_stats['scan_time']:.2f} seconds\n")
                f.write("="*80 + "\n\n")
                
                f.write("📊 STATISTICS:\n")
                f.write(f"   Email Addresses: {len(scan_results['emails'])}\n")
                f.write(f"   Phone Numbers: {len(scan_results['phones'])}\n")
                f.write(f"   Files Found: {len(scan_results['files'])}\n")
                f.write(f"   Basic Credentials: {sum(len(v) for v in scan_results['credentials'].values())}\n")
                f.write(f"   Advanced Patterns: {sum(len(v) for v in scan_results['advanced_patterns'].values())}\n")
                f.write(f"   Pages Scanned: {scan_stats['scanned_pages']}\n")
                f.write(f"   Vulnerabilities Found: {scan_stats['found_vulnerabilities']}\n")
                f.write(f"   Total Files Saved: {saved_count}\n")
                f.write("\n" + "="*80 + "\n\n")
                
                if scan_results["security_headers"]:
                    f.write("🛡️ SECURITY HEADLERS ANALYSIS:\n\n")
                    for header, status in scan_results["security_headers"].items():
                        if status == "Missing":
                            f.write(f"   ⚠️ {header}: {status}\n")
                        else:
                            f.write(f"   ✅ {header}: {status}\n")
                    f.write("\n" + "="*80 + "\n\n")
                    
                if scan_results["server_info"]:
                    f.write("🖥️ SERVER INFORMATION:\n\n")
                    for key, value in scan_results["server_info"].items():
                        f.write(f"   {key}: {value}\n")
                    f.write("\n" + "="*80 + "\n\n")
                    
                if scan_results["credentials"] or scan_results["advanced_patterns"]:
                    f.write("🔐 SECURITY FINDINGS SUMMARY:\n\n")
                    
                    if scan_results["credentials"]:
                        for pattern_name, matches in scan_results["credentials"].items():
                            if matches:
                                f.write(f"[{pattern_name.upper()}] - {len(matches)} found\n")
                                for match in matches[:3]:  # Показываем только первые 3
                                    formatted = self.format_credential(pattern_name, match)
                                    f.write(f"  {formatted}\n")
                                if len(matches) > 3:
                                    f.write(f"  ... and {len(matches) - 3} more\n")
                                f.write("\n")
                                
                    if scan_results["advanced_patterns"]:
                        for pattern_name, matches in scan_results["advanced_patterns"].items():
                            if matches:
                                f.write(f"[ADVANCED - {pattern_name.upper()}] - {len(matches)} found\n")
                                for match in matches[:3]:  # Показываем только первые 3
                                    f.write(f"  {match}\n")
                                if len(matches) > 3:
                                    f.write(f"  ... and {len(matches) - 3} more\n")
                                f.write("\n")
                                
            self.log_message("✅ Created SECURITY_SCAN_SUMMARY.txt", "SUCCESS")
            saved_count += 1
        except Exception as e:
            self.log_message(f"❌ Error creating summary file: {e}", "ERROR")
            
        self.log_message(f"✨ ALL RESULTS SAVED! Folder: {folder_name}", "SUCCESS")
        messagebox.showinfo("Success", 
            f"✅ Results saved successfully!\n\n"
            f"📂 Folder: {folder_name}\n\n"
            f"Structure:\n"
            f"  • emails/ - email addresses\n"
            f"  • phones/ - phone numbers\n"
            f"  • files/ - file links\n"
            f"  • credentials/ - basic credentials\n"
            f"  • advanced_patterns/ - advanced security findings\n"
            f"  • security_headers.txt - headers analysis\n"
            f"  • robots.txt - robots file\n"
            f"  • SECURITY_SCAN_SUMMARY.txt - complete report\n\n"
            f"Total files: {saved_count}"
        )
        
    def format_credential(self, pattern_name, match):
        if pattern_name == 'email_password':
            if isinstance(match, tuple) and len(match) == 2:
                return f"{match[0]}:{match[1]}"
            return str(match)
        elif pattern_name == 'user_password':
            if isinstance(match, tuple) and len(match) == 2:
                return f"{match[0]}:{match[1]}"
            return str(match)
        elif pattern_name == 'database_url':
            if isinstance(match, tuple) and len(match) == 3:
                return f"{match[0]}:{match[1]}@{match[2]}"
            return str(match)
        elif pattern_name == 'ftp_credentials':
            if isinstance(match, tuple) and len(match) == 3:
                return f"ftp://{match[0]}:{match[1]}@{match[2]}"
            return str(match)
        elif pattern_name == 'connection_string':
            if isinstance(match, tuple) and len(match) == 3:
                return f"Server={match[0]};UID={match[1]};PWD={match[2]}"
            return str(match)
        else:
            return str(match)
            
    def export_pdf(self):
        filename = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
            initialfile=f"security_scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        )
        
        if filename:
            try:
                c = canvas.Canvas(filename, pagesize=A4)
                width, height = A4
                
                # Заголовок
                c.setFont("Helvetica-Bold", 20)
                c.drawCentredText(width/2, height - 50, "SECURITY SCANNER PRO REPORT")
                
                c.setFont("Helvetica-Bold", 12)
                c.drawCentredText(width/2, height - 80, f"Target: {self.url_entry.get()}")
                c.drawCentredText(width/2, height - 100, f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
                
                # Статистика
                y_position = height - 140
                c.setFont("Helvetica-Bold", 14)
                c.drawString(40, y_position, "SCAN STATISTICS")
                
                y_position -= 30
                c.setFont("Helvetica", 11)
                
                stats = [
                    f"Email Addresses: {len(scan_results['emails'])}",
                    f"Phone Numbers: {len(scan_results['phones'])}",
                    f"Files Found: {len(scan_results['files'])}",
                    f"Basic Credentials: {sum(len(v) for v in scan_results['credentials'].values())}",
                    f"Advanced Patterns: {sum(len(v) for v in scan_results['advanced_patterns'].values())}",
                    f"Pages Scanned: {scan_stats['scanned_pages']}",
                    f"Vulnerabilities Found: {scan_stats['found_vulnerabilities']}",
                    f"Scan Time: {scan_stats['scan_time']:.2f} seconds"
                ]
                
                for stat in stats:
                    c.drawString(50, y_position, stat)
                    y_position -= 20
                    
                # Заголовки безопасности
                y_position -= 20
                c.setFont("Helvetica-Bold", 14)
                c.drawString(40, y_position, "SECURITY HEADLERS")
                
                y_position -= 30
                c.setFont("Helvetica", 11)
                
                for header, status in scan_results['security_headers'].items():
                    if status == "Missing":
                        c.setFillColor(HexColor("#FF0000"))  # Красный для отсутствующих
                    else:
                        c.setFillColor(HexColor("#00AA00"))  # Зеленый для OK
                        
                    c.drawString(50, y_position, f"{header}: {status}")
                    y_position -= 20
                    
                c.setFillColor(HexColor("#000000"))  # Возвращаем черный цвет
                
                # Основные находки
                if scan_results['credentials'] or scan_results['advanced_patterns']:
                    y_position -= 20
                    c.setFont("Helvetica-Bold", 14)
                    c.drawString(40, y_position, "SECURITY FINDINGS")
                    
                    y_position -= 30
                    c.setFont("Helvetica", 11)
                    
                    for pattern_name, matches in scan_results['credentials'].items():
                        if matches and y_position > 100:
                            c.drawString(50, y_position, f"{pattern_name.upper()}: {len(matches)} found")
                            y_position -= 20
                            for match in matches[:2]:  # Показываем только первые 2
                                if y_position > 100:
                                    formatted = self.format_credential(pattern_name, match)
                                    c.drawString(70, y_position, formatted[:60] + "..." if len(formatted) > 60 else formatted)
                                    y_position -= 15
                            y_position -= 10
                            
                    for pattern_name, matches in scan_results['advanced_patterns'].items():
                        if matches and y_position > 100:
                            c.drawString(50, y_position, f"ADVANCED - {pattern_name.upper()}: {len(matches)} found")
                            y_position -= 20
                            for match in matches[:2]:  # Показываем только первые 2
                                if y_position > 100:
                                    c.drawString(70, y_position, str(match)[:60] + "..." if len(str(match)) > 60 else str(match))
                                    y_position -= 15
                            y_position -= 10
                            
                # Если не хватает места на странице
                if y_position < 100:
                    c.showPage()
                    y_position = height - 50
                    
                # Нижний колонтитул
                c.setFont("Helvetica", 9)
                c.drawString(40, 30, "Generated by Security Scanner PRO - Professional Vulnerability Analysis Tool")
                
                c.save()
                
                self.log_message(f"📄 PDF report exported to {filename}", "SUCCESS")
                messagebox.showinfo("Success", f"PDF report saved to:\n{filename}")
                
            except Exception as e:
                self.log_message(f"❌ Error exporting PDF: {e}", "ERROR")
                messagebox.showerror("Error", f"Failed to export PDF:\n{e}")
                
    def show_graph(self):
        if not scan_results:
            messagebox.showwarning("Warning", "No scan results to display!")
            return
            
        # Создаем окно с графиками
        graph_window = tb.Toplevel(self.root)
        graph_window.title("📊 Security Scan Statistics")
        graph_window.geometry("800x600")
        
        # Создаем фигуру matplotlib
        fig = Figure(figsize=(10, 8), dpi=80)
        fig.patch.set_facecolor('#2b2b2b')
        
        # График 1: Основная статистика
        ax1 = fig.add_subplot(221)
        categories = ['Emails', 'Phones', 'Files', 'Credentials', 'Advanced']
        values = [
            len(scan_results['emails']),
            len(scan_results['phones']),
            len(scan_results['files']),
            sum(len(v) for v in scan_results['credentials'].values()),
            sum(len(v) for v in scan_results['advanced_patterns'].values())
        ]
        
        colors = ['#00ff00', '#00aaff', '#ffaa00', '#ff0066', '#ff00ff']
        bars = ax1.bar(categories, values, color=colors)
        ax1.set_title('Basic Findings', color='white', fontsize=12, fontweight='bold')
        ax1.set_ylabel('Count', color='white')
        ax1.set_facecolor('#3b3b3b')
        ax1.tick_params(colors='white')
        
        # Добавляем значения на бары
        for bar in bars:
            height = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width()/2., height,
                    f'{int(height)}',
                    ha='center', va='bottom', color='white')
                    
        # График 2: Учетные данные
        if scan_results['credentials']:
            ax2 = fig.add_subplot(222)
            cred_categories = list(scan_results['credentials'].keys())[:5]  # Первые 5 категорий
            cred_values = [len(scan_results['credentials'][cat]) for cat in cred_categories]
            
            bars2 = ax2.bar(range(len(cred_categories)), cred_values, color='#ff6600')
            ax2.set_title('Credentials Found', color='white', fontsize=12, fontweight='bold')
            ax2.set_ylabel('Count', color='white')
            ax2.set_xticks(range(len(cred_categories)))
            ax2.set_xticklabels([cat.replace('_', ' ').title() for cat in cred_categories], rotation=45, ha='right', color='white')
            ax2.set_facecolor('#3b3b3b')
            ax2.tick_params(colors='white')
            
            # Добавляем значения
            for bar in bars2:
                height = bar.get_height()
                ax2.text(bar.get_x() + bar.get_width()/2., height,
                        f'{int(height)}',
                        ha='center', va='bottom', color='white')
                        
        # График 3: Круговая диаграмма типов уязвимостей
        ax3 = fig.add_subplot(223)
        vulnerability_types = {
            'Credentials': sum(len(v) for v in scan_results['credentials'].values()),
            'Advanced Patterns': sum(len(v) for v in scan_results['advanced_patterns'].values()),
            'Missing Headers': list(scan_results['security_headers'].values()).count('Missing'),
            'Other': 0  # Можно добавить другие типы
        }
        
        # Удаляем нулевые значения
        vulnerability_types = {k: v for k, v in vulnerability_types.items() if v > 0}
        
        if vulnerability_types:
            labels = list(vulnerability_types.keys())
            sizes = list(vulnerability_types.values())
            colors = ['#ff4444', '#ff8844', '#ffaa44', '#ffcc44']
            
            wedges, texts, autotexts = ax3.pie(sizes, labels=labels, colors=colors, autopct='%1.1f%%', startangle=90)
            ax3.set_title('Vulnerability Distribution', color='white', fontsize=12, fontweight='bold')
            
            # Делаем текст белым
            for text in texts:
                text.set_color('white')
            for autotext in autotexts:
                autotext.set_color('black')
                
        ax3.set_facecolor('#3b3b3b')
        
        # График 4: Временная шкала сканирования
        ax4 = fig.add_subplot(224)
        metrics = {
            'Pages\nScanned': scan_stats['scanned_pages'],
            'Scan Time\n(sec)': int(scan_stats['scan_time']),
            'Vulnerabilities\nFound': scan_stats['found_vulnerabilities']
        }
        
        bars4 = ax4.bar(list(metrics.keys()), list(metrics.values()), color='#00ccff')
        ax4.set_title('Scan Metrics', color='white', fontsize=12, fontweight='bold')
        ax4.set_ylabel('Value', color='white')
        ax4.set_facecolor('#3b3b3b')
        ax4.tick_params(colors='white')
        
        # Добавляем значения
        for bar in bars4:
            height = bar.get_height()
            ax4.text(bar.get_x() + bar.get_width()/2., height,
                    f'{int(height)}',
                    ha='center', va='bottom', color='white')
                    
        fig.tight_layout()
        
        # Встраиваем график в окно
        canvas = FigureCanvasTkAgg(fig, master=graph_window)
        canvas.draw()
        canvas.get_tk_widget().pack(fill=BOTH, expand=True)
        
        # Кнопка сохранения графика
        def save_chart():
            chart_filename = filedialog.asksaveasfilename(
                defaultextension=".png",
                filetypes=[("PNG files", "*.png"), ("All files", "*.*")],
                initialfile=f"security_scan_chart_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
            )
            if chart_filename:
                fig.savefig(chart_filename, facecolor='#2b2b2b', dpi=150)
                messagebox.showinfo("Success", f"Chart saved to:\n{chart_filename}")
                
        tb.Button(graph_window, text="💾 Save Chart", command=save_chart, bootstyle="success").pack(pady=10)
        
    def run(self):
        self.root.mainloop()

# Запуск приложения
if __name__ == "__main__":
    app = SecurityScannerPRO()
    app.run()