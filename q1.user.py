import socket
import os
import base64
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.fernet import Fernet

IP = "127.0.0.1"
PORT = 9091
cipher = None

def recv_all(sock):
    try:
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

def send_msg(sock, msg):
    try:
        if cipher:
            encrypted_data = cipher.encrypt((msg + "\nEND\n").encode())
            sock.send(encrypted_data + b"||MSG_BOUND||")
        else:
            sock.send((msg + "\nEND\n").encode())
    except: pass

def send_file(sock, path):
    path = path.strip().replace('"', '').replace("'", "")
    if not os.path.exists(path):
        print(f"Error: File not found at {path}")
        send_msg(sock, "CANCEL|0")
        return False

    name = os.path.basename(path)
    size = os.path.getsize(path)
    send_msg(sock, f"{name}|{size}")

    if "READY" in recv_all(sock):
        with open(path, "rb") as f:
            if cipher:
                while True:
                    b = f.read(2048)
                    if not b: break
                    encrypted_chunk = cipher.encrypt(b)
                    sock.send(encrypted_chunk + b"||MSG_BOUND||")
            else:
                while True:
                    b = f.read(4096)
                    if not b: break
                    sock.send(b)
        return True
    return False

def main():
    global cipher
    s = socket.socket()
    try: s.connect((IP, PORT))
    except: print("Server is down."); return

    try:
        public_bytes = b""
        while b"||KEY_BOUND||" not in public_bytes:
            chunk = s.recv(4096)
            if not chunk: break
            public_bytes += chunk
        public_bytes = public_bytes.split(b"||KEY_BOUND||")[0]
        server_public_key = serialization.load_pem_public_key(public_bytes)

        session_key = os.urandom(32)
        encrypted_session_key = server_public_key.encrypt(
            session_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        s.send(encrypted_session_key + b"||KEY_BOUND||")
        fernet_key = base64.urlsafe_b64encode(session_key)
        cipher = Fernet(fernet_key)
    except: print("Secure connection failed."); s.close(); return

    while True:
        menu = recv_all(s)
        print(menu)
        c = input("> ")
        send_msg(s, c)

        if c == "3":
            break

        if c == "1" or c == "2":
            print(recv_all(s)); send_msg(s, input('> ')) # Username
            print(recv_all(s)); send_msg(s, input('> ')) # Password

            if c == "1":
                print(recv_all(s)); send_msg(s, input('> ')) # Role
                print(recv_all(s))
            else:
                res = recv_all(s)
                print(res)
                if "Login OK" in res:
                    role = res.split("|")[1]

                    while True:
                        inner_menu = recv_all(s)
                        print(inner_menu)
                        action = input("> ")
                        send_msg(s, action)

                        if (role == "student" and action == "4") or (role == "teacher" and action == "3"):
                            print(recv_all(s)); break

                        elif (role == "student" and action == "2") or (role == "teacher" and action == "1"):
                            print(recv_all(s))
                            if role == "student":
                                send_msg(s, input('> '))
                                print(recv_all(s))
                            f_path = input("File path: ")
                            if send_file(s, f_path): print(recv_all(s))
                            else: print("Cancelled.")
                            input("\nPress Enter to continue...")
                            continue

                        elif role == "teacher" and action == "2":
                            #
                            server_resp = recv_all(s)
                            if "SELECT_STUDENT" in server_resp:
                                student_menu_text = server_resp.split("|")[1]
                                print(student_menu_text)
                                send_msg(s, input('> ')) #
                            else:
                                print(server_resp)
                                input("\nPress Enter to continue...")
                                continue

                            print(recv_all(s)); send_msg(s, input('> ')) # Exercise Name
                            print(recv_all(s)); send_msg(s, input('> ')) # Grade
                            print(recv_all(s)) # "Grade saved"
                            input("\nPress Enter to continue...")
                            continue
                        else:
                            response = recv_all(s)
                            print(response)
                            if "name" in response.lower() or "student" in response.lower():
                                send_msg(s, input('> '))
                                print(recv_all(s))
                            input("\nPress Enter to continue...")
    s.close()

if __name__ == "__main__": main()
