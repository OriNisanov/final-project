import socket
import threading
import hashlib
import json
import os
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.fernet import Fernet

IP = "0.0.0.0"
PORT = 9091
USERS_FILE = "users.json"
EXERCISES_DIR = "exercises"
SOLUTIONS_DIR = "solutions"

os.makedirs(EXERCISES_DIR, exist_ok=True)
os.makedirs(SOLUTIONS_DIR, exist_ok=True)

client_ciphers = {}

def send(sock, msg):
    try:

        cipher = client_ciphers.get(sock)
        if cipher:
            encrypted_data = cipher.encrypt((msg + "\nEND\n").encode())
            sock.send(encrypted_data + b"||MSG_BOUND||")
        else:
            sock.send((msg + "\nEND\n").encode())
    except: pass

def recv(sock):
    try:
        cipher = client_ciphers.get(sock)
        # after the rsa handshke
        if cipher:
            data = b""
            while b"||MSG_BOUND||" not in data:
                chunk = sock.recv(4096)
                if not chunk: break
                data += chunk
            if not data: return ""
            encrypted_chunk = data.split(b"||MSG_BOUND||")[0]
            decrypted_data = cipher.decrypt(encrypted_chunk).decode()
            return decrypted_data.replace("END", "").strip()
        else:
            data = ""
            while "END" not in data:
                chunk = sock.recv(4096).decode()
                if not chunk: break
                data += chunk
            return data.replace("END", "").strip()
    except: return ""

def receive_file(sock, folder):
    header = recv(sock)
    if not header or "|" not in header or "CANCEL" in header:
        return False

    try:
        name, size = header.split("|")
        size = int(size)
        send(sock, "READY")
        path = os.path.join(folder, name)
        received = 0
        cipher = client_ciphers.get(sock)
# when the student upload file
        with open(path, "wb") as f:
            if cipher:
                while received < size:
                    data = b""
                    while b"||MSG_BOUND||" not in data:
                        chunk = sock.recv(4096)
                        if not chunk: break
                        data += chunk
                    if not data: break
                    encrypted_chunk = data.split(b"||MSG_BOUND||")[0]
                    decrypted_chunk = cipher.decrypt(encrypted_chunk)
                    f.write(decrypted_chunk)
                    received += len(decrypted_chunk)
            else:
                while received < size:
                    chunk = sock.recv(min(4096, size - received))
                    if not chunk: break
                    f.write(chunk)
                    received += len(chunk)
        return True
    except:
        return False

def student_menu(sock, user):
    while True:
        send(sock, "\n1. View exercises\n2. Upload solution\n3. Get score\n4. Logout")
        c = recv(sock)
        if c == "1":
            files = os.listdir(EXERCISES_DIR)
            send(sock, "Exercises:\n" + "\n".join(files) if files else "No exercises")
        elif c == "2":
            send(sock, "Exercise name:")
            ex = recv(sock)
            send(sock, "Send file now")
            path = os.path.join(SOLUTIONS_DIR, user["username"])
            os.makedirs(path, exist_ok=True)
            if receive_file(sock, path): send(sock, "Uploaded successfully")
            else: send(sock, "Failed")
        elif c == "3":
            send(sock, "Exercise name:")
            ex = recv(sock)
            send(sock, f"Score: {user['scores'].get(ex, 'N/A')}")
        elif c == "4":
            send(sock, "Bye!"); break

def teacher_menu(sock, users):
    while True:
        send(sock, "\n1. Upload exercise\n2. Grade student\n3. Logout")
        c = recv(sock)
        if c == "1":
            send(sock, "Send file now")
            if receive_file(sock, EXERCISES_DIR): send(sock, "Uploaded")
            else: send(sock, "Failed")
        elif c == "2":
            # 1. Filtering and displaying a list of students from the user file
            students = [u for u in users if u.get("role") == "student"]

            if not students:
                send(sock, "SELECT_STUDENT|No students registered in the system.")
                continue

            #
            student_list_msg = "Select a student:\n"
            for idx, s in enumerate(students, 1):
                student_list_msg += f"{idx}. {s['username']}\n"
            student_list_msg += "Choose number:"

            send(sock, f"SELECT_STUDENT|{student_list_msg}")
            choice = recv(sock)

            try:
                student_idx = int(choice) - 1
                if student_idx < 0 or student_idx >= len(students):
                    send(sock, "Invalid selection")
                    continue
                s_name = students[student_idx]["username"]
            except ValueError:
                send(sock, "Invalid selection")
                continue

            #
            send(sock, "Exercise name:")
            ex_name = recv(sock)


            send(sock, "Grade:")
            grade = recv(sock)

            found = False
            for u in users:
                if u["username"] == s_name:
                    u["scores"][ex_name] = grade
                    found = True
                    break
            if found:
                send(sock, "Grade saved")
                with open(USERS_FILE, "w") as f: json.dump(users, f, indent=4)
            else:
                send(sock, "Student not found")
        elif c == "3":
            send(sock, "Bye!")
            break

def handle(sock):
    try:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        # encoding the public_key not encrypt
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        # send to the user the key
        sock.send(public_bytes + b"||KEY_BOUND||")
        # get all the  encrypt key from the user
        encrypted_session_key = b""
        while b"||KEY_BOUND||" not in encrypted_session_key:
            # key of the fernet
            chunk = sock.recv(4096)
            if not chunk:
                break
            encrypted_session_key += chunk
        encrypted_session_key = encrypted_session_key.split(b"||KEY_BOUND||")[0]
        # rsa
        session_key = private_key.decrypt(
            # decrypt the sesssion key
            encrypted_session_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        # just encodind the sessiok key to 64 base
        fernet_key = base64.urlsafe_b64encode(session_key)
        # crate a variable that just save the session key
        client_ciphers[sock] = Fernet(fernet_key)

        users = []
        if os.path.exists(USERS_FILE):
            with open(USERS_FILE, "r") as f: users = json.load(f)

        while True:
            send(sock, "1. Register\n2. Login\n3. Exit")
            c = recv(sock)
            if c == "1":
                send(sock, "User:")
                u = recv(sock)
                send(sock, "Pass:")
                p = recv(sock)
                send(sock, "Role:")
                r = recv(sock)
                users.append({"username":u, "password":hashlib.sha256(p.encode()).hexdigest(), "role":r,"scores":{}} )
                with open(USERS_FILE, "w") as f: json.dump(users, f, indent=4)
                send(sock, "Registered")
            elif c == "2":
                send(sock, "User:")
                u = recv(sock)
                send(sock, "Pass:")
                p = recv(sock)
                hp = hashlib.sha256(p.encode()).hexdigest()
                user = next((x for x in users if x["username"] == u and x["password"] == hp), None)
                if user:
                    send(sock, f"Login OK|{user['role']}")
                    if user["role"] == "student": student_menu(sock, user)
                    else: teacher_menu(sock, users)
                else:
                    send(sock, "Login failed")
            elif c == "3":
                break
    finally:
        # clean the user and key from the dictionary
        if sock in client_ciphers: del client_ciphers[sock]
        sock.close()

def main():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((IP, PORT)); server.listen(5)
    print("Server ready...")
    while True:
        c, a = server.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

if __name__ == "__main__": main()
