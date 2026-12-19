import sqlite3
from datetime import datetime
import re
LINUX_PATTERN = r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([\w.-]+)(?:\[(\d+)\])?:\s+(.+)$"


#Filindlæsning funktion#
def read_log_file(file_path):
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            lines = file.readlines()
            return lines

    except FileNotFoundError:
        print("Fejl: Filen blev ikke fundet.")
        return None

    except (OSError, UnicodeError):
        print("Fejl: Filen kunne ikke læses.")
        return None




#format identification for log files#
def identify_log_format(lines):
    for line in lines:
        line = line.strip()

        if re.match(LINUX_PATTERN, line):
            return "linux"

        fields = line.split("|")
        keys = []

        for field in fields:
            if "=" in field:
                key, value = field.split("=", 1)
                keys.append(key)

        if "timestamp" in keys and "client_id" in keys and "request_id" in keys:
            return "api"

    return None




#parsing function for linux logs# 
def parse_linux_line(line):
    match = re.match(LINUX_PATTERN, line.strip())

    if match is None:
        return None

    data = {
        "month": match.group(1),
        "day": int(match.group(2)),
        "time": match.group(3),
        "hostname": match.group(4),
        "process": match.group(5),
        "pid": None,
        "message": match.group(7),
        "username": None,
        "source_ip": None,
        "port": None
    }
    

    if match.group(6) is not None:
        data["pid"] = int(match.group(6))

    message = data["message"]
    username_match = None

    if data["process"] == "sshd":
        username_match = re.search(
            r"(?:for (?:invalid user |user )?|Invalid user )(\S+)",
            message
        )

        ip_match = re.search(r"from (\S+)", message)
        port_match = re.search(r"from \S+ port (\d+)", message)

        if ip_match:
            data["source_ip"] = ip_match.group(1)

        if port_match:
            data["port"] = int(port_match.group(1))

    elif data["process"] == "sudo":
        username_match = re.search(r"\buser=([^;\s]+)", message)

        if username_match is None:
            username_match = re.match(r"(\S+)\s+:", message)

    elif data["process"] == "CRON":
        username_match = re.match(r"\((\S+)\)", message)

    if username_match:
        data["username"] = username_match.group(1)

    return data




#Parse function for API logs#
def parse_api_line(line):
    fields = line.strip().split("|")
    data = {}

    for field in fields:
        if "=" not in field:
            return None

        key, value = field.split("=", 1)

        if key == "" or key in data:
            return None

        data[key] = value

    optional_fields = [
        "order_id",
        "product_id",
        "quantity",
        "reason"
    ]

    for key in optional_fields:
        if key not in data:
            data[key] = None

    return data




#Valideringsfunktion for linux logs#
def validate_linux_record(record):
    if record is None:
        return False

    months = [
        "Jan", "Feb", "Mar", "Apr",
        "May", "Jun", "Jul", "Aug",
        "Sep", "Oct", "Nov", "Dec"
    ]

    try:
        month = months.index(record["month"]) + 1

        datetime(2000, month, record["day"])
        datetime.strptime(record["time"], "%H:%M:%S")

        return True

    except ValueError:
        return False




#Valideringsfunktion for API logs, de 7 obligatoriske felter#
def validate_api_record(record):
    if record is None:
        return False

    required_fields = [
        "timestamp",
        "client_id",
        "source_ip",
        "action",
        "request_id",
        "auth_status",
        "result"
    ]

    for key in required_fields:
        if key not in record or not record[key].strip():
            return False

    try:
        timestamp = datetime.strptime(
            record["timestamp"],
            "%Y-%m-%dT%H:%M:%S"
        )

        return timestamp.isoformat() == record["timestamp"]

    except ValueError:
        return False




#Database oprettelse funktion#
def initialize_database():
    connection = None

    try:
        connection = sqlite3.connect("logs.db")
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS linux_logs (
                id INTEGER PRIMARY KEY,
                month TEXT NOT NULL,
                day INTEGER NOT NULL,
                time TEXT NOT NULL,
                hostname TEXT NOT NULL,
                process TEXT NOT NULL,
                pid INTEGER,
                message TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                port INTEGER
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS api_logs (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                client_id TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                action TEXT NOT NULL,
                request_id TEXT NOT NULL,
                auth_status TEXT NOT NULL,
                result TEXT NOT NULL,
                order_id TEXT,
                product_id TEXT,
                quantity TEXT,
                reason TEXT
            )
        """)

        connection.commit()
        print("Databasen er initialiseret.")
        return True

    except sqlite3.Error as error:
        print("Databasefejl:", error)
        return False

    finally:
        if connection is not None:
            connection.close()





#opretter en funktion til at gemme logdata i databasen#
def save_logs(log_type, parsed_logs):
    connection = None

    try:
        connection = sqlite3.connect("logs.db")
        cursor = connection.cursor()

        if log_type == "linux":
            cursor.executemany("""
                INSERT INTO linux_logs (
                    month, day, time, hostname, process,
                    pid, message, username, source_ip, port
                )
                VALUES (
                    :month, :day, :time, :hostname, :process,
                    :pid, :message, :username, :source_ip, :port
                )
            """, parsed_logs)

        else:
            cursor.executemany("""
                INSERT INTO api_logs (
                    timestamp, client_id, source_ip, action,
                    request_id, auth_status, result,
                    order_id, product_id, quantity, reason
                )
                VALUES (
                    :timestamp, :client_id, :source_ip, :action,
                    :request_id, :auth_status, :result,
                    :order_id, :product_id, :quantity, :reason
                )
            """, parsed_logs)

        connection.commit()
        print("Antal registreringer gemt:", len(parsed_logs))

    except (sqlite3.Error, OverflowError) as error:
        print("Fejl ved lagring:", error)

    finally:
        if connection is not None:
            connection.close()




#Sikkerhedsanalyse#
def count_security_events(log_type, parsed_logs):

    if log_type == "linux":
        counts = {
            "Mislykkede SSH-login": 0,
            "Loginforsøg med ukendte brugere": 0,
            "Mislykkede sudo-autentificeringer": 0
        }

        for record in parsed_logs:
            process = record["process"]
            message = record["message"].lower()

            if process == "sshd":

                if "failed password" in message:
                    counts["Mislykkede SSH-login"] += 1

                if "invalid user" in message:
                    counts["Loginforsøg med ukendte brugere"] += 1

            elif process == "sudo":

                if ("authentication failure" in message
                    or "incorrect password attempts" in message):
                    counts["Mislykkede sudo-autentificeringer"] += 1

    else:
        counts = {
            "AUTHENTICATION_FAILED": 0,
            "AUTHORIZATION_FAILED": 0,
            "RATE_LIMIT_EXCEEDED": 0
        }

        for record in parsed_logs:
            result = record["result"]

            if result in counts:
                counts[result] += 1

    return counts




#Denne funktion giver et bedre overblik over behandlingsresultatet og sikkerhedsanalysen for de indlæste logfiler i terminalen.
def display_results(log_type, parsed_logs, skipped, security_counts):
    print("\n--- Behandlingsresultat ---")

    if log_type == "linux":
        print("Logformat: Linux-serverlog")
    else:
        print("Logformat: B2B-API-log")

    print("Antal indlæste linjer:", len(parsed_logs) + skipped)
    print("Antal gyldige logregistreringer:", len(parsed_logs))
    print("Antal oversprungne linjer:", skipped)

    print("\n--- Sikkerhedsoverblik ---")

    for event, count in security_counts.items():
        print(event + ":", count)

    choice = input(
        "\nVis strukturerede logregistreringer? (j/n): "
    ).strip().lower()

    if choice == "j":
        for number, record in enumerate(parsed_logs, start=1):
            print("\n--- Registrering", number, "---")

            for key, value in record.items():
                print(key + ":", value)






#Output#
file_path = input("Angiv stien til logfilen: ")
lines = read_log_file(file_path)

if lines is not None:
    print("Filen blev indlæst.")

    log_type = identify_log_format(lines)

    if log_type is None:
        print("Fejl: Ukendt logformat.")

    else:
        parsed_logs = []
        skipped = 0

        for line_number, line in enumerate(lines, start=1):

            if not line.strip():
                skipped += 1
                continue

            try:
                if log_type == "linux":
                    record = parse_linux_line(line)
                    valid = validate_linux_record(record)
                else:
                    record = parse_api_line(line)
                    valid = validate_api_record(record)

            except ValueError:
                valid = False

            if valid:
                parsed_logs.append(record)
            else:
                skipped += 1
                print("Ugyldig logregistrering på linje:", line_number)

        if initialize_database():
            save_logs(log_type, parsed_logs)

        security_counts = count_security_events(
            log_type, parsed_logs
        )

        display_results(
            log_type, parsed_logs, skipped, security_counts
        )