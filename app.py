#!/usr/bin/env python3
from flask import Flask, render_template, request, jsonify, send_file
import re
from collections import defaultdict, Counter
import os
import tempfile
from datetime import datetime
import json

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB
app.config['UPLOAD_FOLDER'] = tempfile.gettempdir()


def get_suspicion_score(method, path, user_agent):
    """Определение уровня подозрительности запроса"""
    # Высокий риск
    high_risk_patterns = [
        r'\.php$', r'\.phtml$', r'\.phar$',
        r'/shell', r'/cmd', r'/exec', r'/eval',
        r'/base64', r'/wso', r'/c99', r'/r57',
        r'44ef2fd500c9', r'[a-f0-9]{32}\.php'  # случайные имена
    ]

    # Средний риск
    medium_risk_patterns = [
        r'/wp-login', r'/xmlrpc', r'/\.sql',
        r'/\.bak', r'/config', r'/backup',
        r'/\.env', r'/\.git'
    ]

    for pattern in high_risk_patterns:
        if re.search(pattern, path, re.IGNORECASE):
            return 'high'

    if method == 'POST' and re.search(r'\.php$', path, re.IGNORECASE):
        return 'high'

    for pattern in medium_risk_patterns:
        if re.search(pattern, path, re.IGNORECASE):
            return 'medium'

    # Старые user-agent (боты)
    if re.search(r'(Chrome/[0-4]|MSIE [0-9]|Windows NT 5)', user_agent):
        return 'medium'

    return 'low'


def parse_log_line(line):
    """
    Парсинг строки лога формата:
    домен IP - - [дата] "METHOD /path HTTP/1.x" КОД размер "referer" "user-agent"
    """
    # Основной паттерн
    pattern = r'^(\S+)\s+(\S+)\s+-\s+-\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s]+)\s+[^"]+"\s+200\s+\d+\s+"[^"]*"\s+"([^"]*)"'

    match = re.search(pattern, line)
    if match:
        return {
            'domain': match.group(1),
            'ip': match.group(2),
            'date': match.group(3),
            'method': match.group(4),
            'path': match.group(5),
            'user_agent': match.group(6)[:200]  # ограничиваем длину
        }
    return None


def analyze_log_file(file_path):
    """Анализ файла лога"""
    entries = []
    stats = {
        'total_200': 0,
        'methods': Counter(),
        'ips': Counter(),
        'paths': Counter(),
        'suspicious': {'high': 0, 'medium': 0, 'low': 0}
    }

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue

                # Ищем строки с кодом 200
                if ' 200 ' in line:
                    parsed = parse_log_line(line)
                    if parsed:
                        score = get_suspicion_score(
                            parsed['method'],
                            parsed['path'],
                            parsed['user_agent']
                        )

                        parsed['score'] = score
                        entries.append(parsed)

                        # Статистика
                        stats['total_200'] += 1
                        stats['methods'][parsed['method']] += 1
                        stats['ips'][parsed['ip']] += 1
                        stats['paths'][parsed['path']] += 1
                        stats['suspicious'][score] += 1

    except Exception as e:
        raise Exception(f"Ошибка чтения файла: {e}")

    return entries, stats


@app.route('/')
def index():
    """Главная страница"""
    return render_template('index.html')


@app.route('/upload', methods=['POST'])
def upload_file():
    """Загрузка и анализ файла лога"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'Файл не загружен'}), 400

        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'Файл не выбран'}), 400

        if not file.filename.endswith(('.log', '.txt')):
            return jsonify({'error': 'Поддерживаются только .log и .txt файлы'}), 400

        # Сохраняем временный файл
        temp_file = tempfile.NamedTemporaryFile(delete=False, suffix='.log')
        file.save(temp_file.name)
        temp_file.close()

        # Анализируем
        entries, stats = analyze_log_file(temp_file.name)

        # Удаляем временный файл
        os.unlink(temp_file.name)

        # Преобразуем Counter в словарь для JSON
        stats['methods'] = dict(stats['methods'])
        stats['ips'] = dict(stats['ips'].most_common(20))
        stats['paths'] = dict(stats['paths'].most_common(20))

        return jsonify({
            'success': True,
            'entries': entries,
            'stats': stats
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/export')
def export_csv():
    """Экспорт результатов в CSV"""
    # Эта функция будет получать данные из session или запроса
    # Для простоты пока заглушка
    return jsonify({'error': 'Реализация через POST'}), 501


if __name__ == '__main__':
    # Создаем папку для шаблонов если её нет
    os.makedirs('templates', exist_ok=True)

    # Запускаем сервер
    app.run(host='0.0.0.0', port=5000, debug=True)
