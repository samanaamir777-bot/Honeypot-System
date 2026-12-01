
from flask import Flask, render_template, request, redirect, url_for
from datetime import datetime
import csv
import os

app = Flask(__name__)


# LOGIN PAGE
@app.route('/', methods=['GET', 'POST'])
def home():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        time = datetime.now()
        ip = request.remote_addr

        previous_attempts = 0

        # Count previous attempts from this IP
        if os.path.exists('attempts.csv'):
            with open('attempts.csv', 'r') as file:
                reader = csv.reader(file)

                for attempt in reader:
                    if len(attempt) >= 4 and attempt[2] == ip:
                        previous_attempts += 1

        # Detect suspicious activity
        if previous_attempts >= 2:
            status = "Blocked"
        else:
            status = "Normal"

        # Save login attempt
        with open('attempts.csv', 'a', newline='') as file:
            writer = csv.writer(file)
            writer.writerow([
                username,
                time,
                ip,
                len(password),
                status
            ])

        # Redirect blocked visitor
        if status == "Blocked":
            return redirect(url_for('honeypot'))

        return "Login Failed! Attempt recorded."

    return render_template('index.html')


# HONEYPOT PAGE
@app.route('/honeypot')
def honeypot():

    ip = request.remote_addr
    time = datetime.now()

    # Save honeypot access
    with open('honeypot_logs.csv', 'a', newline='') as file:
        writer = csv.writer(file)
        writer.writerow([ip, time, "Honeypot Access"])

    return render_template('honeypot.html')


# ADMIN DASHBOARD
@app.route('/admin')
def admin():

    attempts = []
    honeypot_logs = []

    # Read login attempts
    if os.path.exists('attempts.csv'):
        with open('attempts.csv', 'r') as file:
            reader = csv.reader(file)
            attempts = list(reader)

    # Read honeypot logs
    if os.path.exists('honeypot_logs.csv'):
        with open('honeypot_logs.csv', 'r') as file:
            reader = csv.reader(file)
            honeypot_logs = list(reader)

    ip_counts = {}
    suspicious_attempts = 0
    normal_attempts = 0
    blocked_ips = []

    for attempt in attempts:

        if len(attempt) >= 4:

            ip = attempt[2]
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

            status = attempt[4] if len(attempt) >= 5 else "Normal"

            if status == "Blocked":
                suspicious_attempts += 1

                if ip not in blocked_ips:
                    blocked_ips.append(ip)

            else:
                normal_attempts += 1

    total_attempts = len(attempts)
    unique_ips = len(ip_counts)

    # Search and filter
    search = request.args.get('search', '').lower()
    status_filter = request.args.get('status', 'All')

    filtered_attempts = []

    for attempt in attempts:

        if len(attempt) < 4:
            continue

        username = attempt[0].lower()
        ip = attempt[2]
        status = attempt[4] if len(attempt) >= 5 else "Normal"

        matches_search = (
            search in username or search in ip.lower()
        )

        matches_status = (
            status_filter == "All" or status == status_filter
        )

        if matches_search and matches_status:
            filtered_attempts.append(attempt)

    return render_template(
        'admin.html',
        attempts=attempts,
        filtered_attempts=filtered_attempts,
        total_attempts=total_attempts,
        unique_ips=unique_ips,
        ip_counts=ip_counts,
        suspicious_attempts=suspicious_attempts,
        normal_attempts=normal_attempts,
        blocked_ips=blocked_ips,
        honeypot_logs=honeypot_logs,
        search=search,
        status_filter=status_filter
    )


# RUN APPLICATION
if __name__ == '__main__':
    app.run(debug=True)
