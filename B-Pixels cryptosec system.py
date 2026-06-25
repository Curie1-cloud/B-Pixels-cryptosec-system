
from tkinter import *
from tkinter import filedialog, messagebox, ttk
from PIL import Image, ImageTk
import os
import socket
import threading
import struct
import smtplib
from email.mime.text import MIMEText
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
import base64
from pathlib import Path
import subprocess
import platform
import time
import hashlib

VERIFY_TAG = "BPIXELS:"
FILE_PREFIX = "FILE:"
TEXT_PREFIX = "TEXT:"
TCP_PORT = 55050
BUFFER_SIZE = 65536
SAVE_DIR = os.path.join(os.path.expanduser("~"), "Desktop", "BPixelsReceived")
SENDER_EMAIL = "christelleuwayo0@gmail.com"
APP_PASSWORD = "geue pjdc umpf rtaq"

def validate_key_strength(key):
    if len(key) < 8:
        return False, "Key is too short. Minimum 8 characters required."
    has_letter = any(c.isalpha() for c in key)
    has_digit = any(c.isdigit() for c in key)
    has_symbol = any(not c.isalnum() for c in key)
    if not (has_letter and has_digit and has_symbol):
        return False, "Key must contain at least one letter, one number, and one symbol."
    return True, ""

def derive_encryption_key(password, length=32):

    return hashlib.sha256(password.encode()).digest()

def xor_encrypt_decrypt(data, password):

    key = derive_encryption_key(password)
    key_length = len(key)
    
    if isinstance(data, str):
        data = data.encode('utf-8')
    
    result = bytearray()
    for i, byte in enumerate(data):
        result.append(byte ^ key[i % key_length])
    
    return result

def encrypt_message(message, password):

    encrypted_bytes = xor_encrypt_decrypt(message, password)
    return base64.b64encode(encrypted_bytes).decode('ascii')

def decrypt_message(encrypted_b64, password):

    encrypted_bytes = base64.b64decode(encrypted_b64)
    decrypted_bytes = xor_encrypt_decrypt(encrypted_bytes, password)
    return decrypted_bytes.decode('utf-8')

def analyse_image_pixels(image_path):
    img = Image.open(image_path).convert("RGB")
    pixels = list(img.getdata())
    total = sum(r for r, g, b in pixels[:100])
    component = total % 26
    return component if component != 0 else 1

def encode_stegano(image_path, message):
    img = Image.open(image_path).convert("RGB")
    encoded_img = img.copy()
    width, height = img.size
    binary_msg = ''.join(format(ord(c), '08b') for c in (message + "##"))
    if len(binary_msg) > width * height * 3:
        raise ValueError(
            f"The image is too small to hold this message.\n"
            f"Message size: {len(binary_msg)//8} bytes\n"
            f"Image capacity: {(width*height*3)//8} bytes\n"
            f"Please choose a larger image."
        )
    idx = 0
    for y in range(height):
        for x in range(width):
            pixel = list(img.getpixel((x, y)))
            for n in range(3):
                if idx < len(binary_msg):
                    pixel[n] = (pixel[n] & ~1) | int(binary_msg[idx])
                    idx += 1
            encoded_img.putpixel((x, y), tuple(pixel))
            if idx >= len(binary_msg):
                break
        if idx >= len(binary_msg):
            break
    base = os.path.splitext(os.path.basename(image_path))[0]
    output_path = os.path.join(os.path.dirname(image_path), f"encoded_{base}.png")
    encoded_img.save(output_path, format="PNG")
    return output_path

def decode_stegano(image_path):
    img = Image.open(image_path).convert("RGB")
    width, height = img.size
    bits = ""
    message = ""
    for y in range(height):
        for x in range(width):
            pixel = img.getpixel((x, y))
            for n in range(3):
                bits += str(pixel[n] & 1)
            while len(bits) >= 8:
                char = chr(int(bits[:8], 2))
                bits = bits[8:]
                message += char
                if message.endswith("##"):
                    return message[:-2]
    return message

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "Unavailable"

def send_image_tcp(image_path, target_ip, port=TCP_PORT):
    filename = os.path.basename(image_path)
    fn_bytes = filename.encode("utf-8")
    with open(image_path, "rb") as f:
        file_data = f.read()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(15)
        s.connect((target_ip, port))
        s.sendall(struct.pack("!I", len(fn_bytes)))
        s.sendall(fn_bytes)
        s.sendall(struct.pack("!Q", len(file_data)))
        sent = 0
        while sent < len(file_data):
            chunk = file_data[sent:sent + BUFFER_SIZE]
            s.sendall(chunk)
            sent += len(chunk)

def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Connection closed before all data arrived.")
        data += chunk
    return data

def start_tcp_receiver(on_received_callback, port=TCP_PORT):
    stop_event = threading.Event()
    try:
        os.makedirs(SAVE_DIR, exist_ok=True)
        print(f"Save directory created/verified at: {SAVE_DIR}")
    except Exception as e:
        print(f"Error creating directory: {e}")
    
    def _listen():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.settimeout(1.0)
        try:
            srv.bind(("", port))
            srv.listen(1)
            while not stop_event.is_set():
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                with conn:
                    try:
                        fn_len = struct.unpack("!I", recv_exact(conn, 4))[0]
                        filename = recv_exact(conn, fn_len).decode("utf-8")
                        file_size = struct.unpack("!Q", recv_exact(conn, 8))[0]
                        file_data = b""
                        while len(file_data) < file_size:
                            remaining = file_size - len(file_data)
                            chunk = conn.recv(min(BUFFER_SIZE, remaining))
                            if not chunk:
                                break
                            file_data += chunk
                        save_path = os.path.join(SAVE_DIR, filename)
                        with open(save_path, "wb") as f:
                            f.write(file_data)
                        print(f"File saved successfully at: {save_path}")
                        if on_received_callback:
                            on_received_callback(save_path)
                    except Exception as e:
                        print(f"Error receiving file: {e}")
                        if on_received_callback:
                            on_received_callback(None)
        except OSError as e:
            print(f"Socket error: {e}")
        finally:
            srv.close()
    t = threading.Thread(target=_listen, daemon=True)
    t.start()
    return stop_event

class FileViewerDialog(Toplevel):
    def __init__(self, parent, file_path, file_name):
        super().__init__(parent)
        self.title(f"File Viewer - {file_name}")
        self.geometry("700x600")
        self.configure(bg="#1E1E1E")
        self.transient(parent)
        self.grab_set()
        
        text_extensions = ['.txt', '.py', '.js', '.html', '.css', '.json', '.xml', '.md', '.csv']
        file_ext = os.path.splitext(file_name)[1].lower()
        
        main_frame = Frame(self, bg="#1E1E1E")
        main_frame.pack(fill=BOTH, expand=True, padx=10, pady=10)
        
        header_frame = Frame(main_frame, bg="#2D2D2D", relief=FLAT, bd=2)
        header_frame.pack(fill=X, pady=(0, 10))
        
        file_size = os.path.getsize(file_path)
        size_str = self.format_file_size(file_size)
        
        Label(header_frame, text=f"📄 {file_name}", 
              font=("Courier New", 11, "bold"),
              fg="#4CAF50", bg="#2D2D2D").pack(anchor=W, padx=10, pady=5)
        Label(header_frame, text=f"Size: {size_str} | Type: {file_ext.upper() if file_ext else 'Unknown'}",
              font=("Courier New", 9), fg="#888888", bg="#2D2D2D").pack(anchor=W, padx=10, pady=(0, 5))
        
        btn_frame = Frame(main_frame, bg="#1E1E1E")
        btn_frame.pack(fill=X, pady=(0, 10))
        
        Button(btn_frame, text="📂 Open with Default App", 
               bg="#2196F3", fg="white", font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2", command=lambda: self.open_with_default(file_path)).pack(side=LEFT, padx=5)
        
        Button(btn_frame, text="📁 Open File Location", 
               bg="#3A93E7", fg="black", font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2", command=lambda: self.open_file_location(file_path)).pack(side=LEFT, padx=5)
        
        if file_ext in text_extensions:
            Button(btn_frame, text="📖 View Here", 
                   bg="#4CAF50", fg="white", font=("Courier New", 9, "bold"),
                   relief="flat", cursor="hand2", command=lambda: self.view_text_file(file_path)).pack(side=LEFT, padx=5)
        
        self.content_frame = Frame(main_frame, bg="#1E1E1E")
        self.content_frame.pack(fill=BOTH, expand=True)
        
        self.show_file_info(file_path, file_name)
        
        Button(main_frame, text="Close", bg="#555555", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self.destroy).pack(pady=10)
    
    def format_file_size(self, size_bytes):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} TB"
    
    def open_with_default(self, file_path):
        try:
            if platform.system() == "Windows":
                os.startfile(file_path)
            elif platform.system() == "Darwin":
                subprocess.run(["open", file_path])
            else:
                subprocess.run(["xdg-open", file_path])
        except Exception as e:
            messagebox.showerror("Error", f"Could not open file:\n{e}")
    
    def open_file_location(self, file_path):
        try:
            folder_path = os.path.dirname(file_path)
            if platform.system() == "Windows":
                os.startfile(folder_path)
            elif platform.system() == "Darwin":
                subprocess.run(["open", folder_path])
            else:
                subprocess.run(["xdg-open", folder_path])
        except Exception as e:
            messagebox.showerror("Error", f"Could not open folder:\n{e}")
    
    def view_text_file(self, file_path):
        for widget in self.content_frame.winfo_children():
            widget.destroy()
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            text_frame = Frame(self.content_frame, bg="#1E1E1E")
            text_frame.pack(fill=BOTH, expand=True)
            
            scrollbar = Scrollbar(text_frame)
            scrollbar.pack(side=RIGHT, fill=Y)
            
            text_widget = Text(text_frame, wrap=WORD, font=("Courier New", 10),
                               bg="#2D2D2D", fg="#CCCCCC", insertbackground="#4CAF50",
                               yscrollcommand=scrollbar.set)
            text_widget.pack(side=LEFT, fill=BOTH, expand=True)
            scrollbar.config(command=text_widget.yview)
            
            text_widget.insert("1.0", content)
            text_widget.config(state=DISABLED)
            
        except UnicodeDecodeError:
            Label(self.content_frame, 
                  text="⚠️ This file appears to be binary and cannot be displayed as text.\n\nPlease use 'Open with Default App' to view it.",
                  font=("Courier New", 10), fg="#FF5722", bg="#1E1E1E",
                  wraplength=600, justify=CENTER).pack(expand=True)
    
    def show_file_info(self, file_path, file_name):
        for widget in self.content_frame.winfo_children():
            widget.destroy()
        
        info_text = f"""
File Information
{'='*50}

Name: {file_name}
Path: {file_path}
Size: {self.format_file_size(os.path.getsize(file_path))}
Type: {os.path.splitext(file_name)[1].upper()[1:] if os.path.splitext(file_name)[1] else 'Unknown'}

Created: {time.ctime(os.path.getctime(file_path))}
Modified: {time.ctime(os.path.getmtime(file_path))}

{'='*50}

What would you like to do?

• Click 'Open with Default App' to open this file
• Click 'Open File Location' to show in folder
• If this is a text file, click 'View Here' to read it
        """
        
        info_label = Label(self.content_frame, text=info_text,
                           font=("Courier New", 10), fg="#888888", bg="#1E1E1E",
                           justify=LEFT, wraplength=650)
        info_label.pack(expand=True)

class EmailDialog(Toplevel):
    def __init__(self, parent, image_path):
        super().__init__(parent)
        self.title("Send Encoded Image via Email")
        self.image_path = image_path
        self.result = None
        self.geometry("500x400")
        self.configure(bg="#1E1E1E")
        self.transient(parent)
        self.grab_set()
        
        Label(self, text="SEND ENCODED IMAGE VIA EMAIL",
              font=("Courier New", 11, "bold"),
              fg="#4CAF50", bg="#1E1E1E").pack(pady=(16, 8))
        
        Label(self, text=f"From: {SENDER_EMAIL}",
              bg="#1E1E1E", fg="#2196F3",
              font=("Courier New", 9, "bold")).pack(pady=(0, 12))
        
        main_frame = Frame(self, bg="#1E1E1E")
        main_frame.pack(padx=22, pady=10, fill="both", expand=True)
        
        Label(main_frame, text="TO (RECIPIENT EMAIL):",
              bg="#1E1E1E", fg="#FF9800",
              font=("Courier New", 9, "bold")).pack(anchor=W, pady=(0, 4))
        self.recipient_entry = Entry(main_frame, width=45,
                                      font=("Courier New", 10),
                                      bg="#2D2D2D", fg="#4CAF50",
                                      insertbackground="#4CAF50",
                                      relief="flat", bd=4)
        self.recipient_entry.pack(fill=X, pady=(0, 12))
        
        Label(main_frame, text="MESSAGE (OPTIONAL):",
              bg="#1E1E1E", fg="#FF9800",
              font=("Courier New", 9, "bold")).pack(anchor=W, pady=(0, 4))
        
        self.message_text = Text(main_frame, height=6, width=45,
                                  font=("Courier New", 9),
                                  bg="#2D2D2D", fg="#CCCCCC",
                                  insertbackground="#4CAF50",
                                  relief="flat", bd=4,
                                  wrap=WORD)
        self.message_text.pack(fill=BOTH, expand=True, pady=(0, 12))
        
        bf = Frame(self, bg="#1E1E1E")
        bf.pack(pady=(0, 14))
        
        Button(bf, text="SEND EMAIL", width=14, bg="#4CAF50", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self._send_email).grid(row=0, column=0, padx=6)
        
        Button(bf, text="CANCEL", width=10, bg="#555555", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self._cancel).grid(row=0, column=1, padx=6)
        
        self.wait_window(self)
    
    def _send_email(self):
        recipient = self.recipient_entry.get().strip()
        optional_msg = self.message_text.get("1.0", END).strip()
        
        if not recipient:
            messagebox.showerror("Missing Information", "Please enter the recipient's email address.")
            return
        
        try:
            self.send_email_with_attachment(recipient, self.image_path, optional_msg)
            messagebox.showinfo("Success", f"Email sent successfully to {recipient}!")
            self.result = True
            self.destroy()
        except Exception as e:
            messagebox.showerror("Email Error", f"Failed to send email:\n{str(e)}")
    
    def send_email_with_attachment(self, recipient_email, image_path, message_body=""):
        msg = MIMEMultipart()
        msg['From'] = SENDER_EMAIL
        msg['To'] = recipient_email
        msg['Subject'] = "Encoded Image from B-PIXELS CRYPTOSEC SYSTEM"
        
        body = f"""Hello,

Please find attached the encoded image from B-PIXELS CRYPTOSEC SYSTEM.

{message_body}

IMPORTANT: This image contains a hidden encrypted message/file.
To decrypt it, use the B-PIXELS CRYPTOSEC application with the correct secret key.

--
B-PIXELS CRYPTOSEC SYSTEM
Secure Messaging Through Steganography
"""
        msg.attach(MIMEText(body, 'plain'))
        
        with open(image_path, 'rb') as f:
            img_data = f.read()
            image = MIMEImage(img_data, name=os.path.basename(image_path))
            msg.attach(image)
        
        try:
            server = smtplib.SMTP('smtp.gmail.com', 587)
            server.starttls()
            server.login(SENDER_EMAIL, APP_PASSWORD)
            server.send_message(msg)
            server.quit()
        except Exception as e:
            raise Exception(f"SMTP Error: {str(e)}")
    
    def _cancel(self):
        self.destroy()

class FileDialog(Toplevel):
    def __init__(self, parent, title, prompt):
        super().__init__(parent)
        self.title(title)
        self.result = None
        self.selected_file = None
        self.geometry("600x500")
        self.configure(bg="#1E1E1E")
        self.transient(parent)
        self.grab_set()
        
        Label(self, text=prompt,
              bg="#1E1E1E", fg="#CCCCCC",
              font=("Courier New", 9),
              wraplength=540, justify="left").pack(padx=22, pady=(16, 8))
        
        file_frame = Frame(self, bg="#1E1E1E")
        file_frame.pack(padx=22, pady=(0, 12), fill="x")
        
        self.file_path_var = StringVar()
        self.file_path_var.set("No file selected")
        
        Label(file_frame, text="Selected File:", bg="#1E1E1E", fg="#FF9800",
              font=("Courier New", 9, "bold")).pack(anchor=W)
        
        self.file_label = Label(file_frame, textvariable=self.file_path_var,
                                bg="#2D2D2D", fg="#4CAF50",
                                font=("Courier New", 9),
                                relief="flat", bd=4, padx=10, pady=5)
        self.file_label.pack(fill="x", pady=(4, 8))
        
        Button(file_frame, text="BROWSE FOR FILE", bg="#2196F3", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self.browse_file).pack(pady=(0, 8))
        
        info_frame = Frame(self, bg="#1E1E1E")
        info_frame.pack(padx=22, pady=(0, 12), fill="x")
        
        self.info_text = Text(info_frame, height=6, width=55,
                              font=("Courier New", 9),
                              bg="#2D2D2D", fg="#CCCCCC",
                              relief="flat", bd=4,
                              wrap=WORD)
        self.info_text.pack(fill="both", expand=True)
        
        bf = Frame(self, bg="#1E1E1E")
        bf.pack(pady=(0, 14))
        
        Button(bf, text="HIDE THIS FILE", width=14, bg="#4CAF50", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self._ok).grid(row=0, column=0, padx=6)
        
        Button(bf, text="CANCEL", width=10, bg="#555555", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self._cancel).grid(row=0, column=1, padx=6)
        
        self.wait_window(self)
    
    def browse_file(self):
        file_path = filedialog.askopenfilename(
            title="Select File to Hide",
            filetypes=[
                ("All Files", "*.*"),
                ("Text Files", "*.txt"),
                ("PDF Files", "*.pdf"),
                ("Word Documents", "*.docx"),
                ("Images", "*.jpg *.png *.bmp"),
                ("Archives", "*.zip *.rar")
            ]
        )
        if file_path:
            self.selected_file = file_path
            file_size = os.path.getsize(file_path)
            file_name = os.path.basename(file_path)
            file_ext = os.path.splitext(file_name)[1]
            
            size_str = self.format_file_size(file_size)
            self.file_path_var.set(f"{file_name} ({size_str})")
            
            info = f"File Information:\n\n"
            info += f"Name: {file_name}\n"
            info += f"Size: {size_str}\n"
            info += f"Type: {file_ext.upper()[1:] if file_ext else 'Unknown'}\n"
            info += f"Path: {file_path}\n\n"
            info += "⚠️  Note: The file will be base64 encoded, encrypted,\n"
            info += "    then hidden in the image. Maximum file size depends\n"
            info += "    on the cover image dimensions."
            
            self.info_text.delete("1.0", END)
            self.info_text.insert("1.0", info)
    
    def format_file_size(self, size_bytes):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} TB"
    
    def _ok(self):
        if not self.selected_file:
            messagebox.showerror("No File Selected", "Please select a file to hide.")
            return
        self.result = self.selected_file
        self.destroy()
    
    def _cancel(self):
        self.result = None
        self.destroy()

class MessageDialog(Toplevel):
    def __init__(self, parent, title, prompt):
        super().__init__(parent)
        self.title(title)
        self.result = None
        self.real_content = ""
        self.is_hidden = True
        self.geometry("600x450")
        self.configure(bg="#1E1E1E")
        self.transient(parent)
        self.grab_set()
        
        Label(self, text=prompt,
              bg="#1E1E1E", fg="#CCCCCC",
              font=("Courier New", 9),
              wraplength=540, justify="left").pack(padx=22, pady=(16, 8))
        
        text_frame = Frame(self, bg="#1E1E1E")
        text_frame.pack(padx=22, pady=(0, 12), fill="both", expand=True)
        
        scrollbar = Scrollbar(text_frame)
        scrollbar.pack(side=RIGHT, fill=Y)
        
        self.text_widget = Text(text_frame, height=12, width=55,
                                font=("Courier New", 11),
                                bg="#2D2D2D", fg="#4CAF50",
                                insertbackground="#4CAF50",
                                relief="flat", bd=4,
                                wrap=WORD,
                                yscrollcommand=scrollbar.set)
        self.text_widget.pack(side=LEFT, fill=BOTH, expand=True)
        scrollbar.config(command=self.text_widget.yview)
        
        self.text_widget.bind("<KeyRelease>", self._on_key_release)
        self.text_widget.focus_set()
        
        bf = Frame(self, bg="#1E1E1E")
        bf.pack(pady=(0, 14))
        
        self.toggle_btn = Button(bf, text="👁 Show Message", width=14,
                                  bg="#2196F3", fg="white",
                                  font=("Courier New", 8, "bold"),
                                  relief="flat", cursor="hand2",
                                  command=self._toggle_visibility)
        self.toggle_btn.grid(row=0, column=0, padx=6)
        
        Button(bf, text="OK", width=10, bg="#4CAF50", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self._ok).grid(row=0, column=1, padx=6)
        
        Button(bf, text="CANCEL", width=10, bg="#555555", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self._cancel).grid(row=0, column=2, padx=6)
        
        self.after(10, self._initialize_masked_mode)
        self.wait_window(self)
    
    def _initialize_masked_mode(self):
        self.text_widget.delete("1.0", END)
        self.text_widget.insert("1.0", "")
        self.real_content = ""
        self.is_hidden = True
        self.toggle_btn.config(text="👁 Show Message", bg="#2196F3")
    
    def _on_key_release(self, event=None):
        if self.is_hidden:
            self.after(1, self._apply_masking)
    
    def _apply_masking(self):
        current = self.text_widget.get("1.0", END).rstrip('\n')
        if current != self.real_content:
            if len(current) > len(self.real_content):
                new_chars = current[len(self.real_content):]
                self.real_content += new_chars
            elif len(current) < len(self.real_content):
                self.real_content = self.real_content[:len(current)]
            
            self.text_widget.delete("1.0", END)
            self.text_widget.insert("1.0", "*" * len(self.real_content))
    
    def _toggle_visibility(self):
        if self.is_hidden:
            self.text_widget.delete("1.0", END)
            self.text_widget.insert("1.0", self.real_content)
            self.is_hidden = False
            self.toggle_btn.config(text="👁‍🗨 Hide Message", bg="#FF9800")
        else:
            self.real_content = self.text_widget.get("1.0", END).rstrip('\n')
            self.text_widget.delete("1.0", END)
            self.text_widget.insert("1.0", "*" * len(self.real_content))
            self.is_hidden = True
            self.toggle_btn.config(text="👁 Show Message", bg="#2196F3")
    
    def _get_message(self):
        if self.is_hidden:
            return self.real_content
        else:
            return self.text_widget.get("1.0", END).rstrip('\n')
    
    def _ok(self, event=None):
        self.result = self._get_message()
        self.destroy()
    
    def _cancel(self, event=None):
        self.result = None
        self.destroy()

class KeyDialog(Toplevel):
    def __init__(self, parent, title, prompt, show="*"):
        super().__init__(parent)
        self.title(title)
        self.result = None
        self.geometry("550x280")
        self.configure(bg="#1E1E1E")
        self.transient(parent)
        self.grab_set()
        self.resizable(False, False)
        
        main_frame = Frame(self, bg="#1E1E1E")
        main_frame.pack(fill=BOTH, expand=True, padx=22, pady=16)
        
        prompt_frame = Frame(main_frame, bg="#1E1E1E")
        prompt_frame.pack(fill=BOTH, expand=True, pady=(0, 12))
        
        prompt_label = Label(prompt_frame, text=prompt,
                              bg="#1E1E1E", fg="#CCCCCC",
                              font=("Courier New", 9),
                              wraplength=480, justify="left")
        prompt_label.pack(anchor=W)
        
        entry_frame = Frame(main_frame, bg="#1E1E1E")
        entry_frame.pack(fill=X, pady=(0, 16))
        
        self.entry = Entry(entry_frame, show=show, width=40,
                           font=("Courier New", 11),
                           bg="#2D2D2D", fg="#4CAF50",
                           insertbackground="#4CAF50",
                           relief="flat", bd=4)
        self.entry.pack(fill=X)
        self.entry.focus_set()
        self.entry.bind("<Return>", self._ok)
        self.entry.bind("<Escape>", self._cancel)
        
        bf = Frame(main_frame, bg="#1E1E1E")
        bf.pack(side=BOTTOM, fill=X, pady=(10, 0))
        
        Button(bf, text="OK", width=12, bg="#4CAF50", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self._ok).pack(side=LEFT, padx=6)
        
        Button(bf, text="CANCEL", width=12, bg="#555555", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=self._cancel).pack(side=LEFT, padx=6)
        
        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (self.winfo_width() // 2)
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (self.winfo_height() // 2)
        self.geometry(f"+{x}+{y}")
        
        self.wait_window(self)
    
    def _ok(self, event=None):
        self.result = self.entry.get()
        self.destroy()
    
    def _cancel(self, event=None):
        self.result = None
        self.destroy()

class WrongKeyDialog(Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Incorrect Decryption Key")
        self.choice = "cancel"
        self.geometry("450x300")
        self.resizable(False, False)
        self.configure(bg="#1E1E1E")
        self.transient(parent)
        self.grab_set()
        
        main_frame = Frame(self, bg="#1E1E1E")
        main_frame.pack(fill=BOTH, expand=True, padx=20, pady=16)
        
        top_frame = Frame(main_frame, bg="#1E1E1E")
        top_frame.pack(fill="x", pady=(0, 12))
        Label(top_frame, text="  X  ", bg="#C62828", fg="white",
              font=("Courier New", 14, "bold"), width=4).pack(side="left", padx=(0, 12))
        Label(top_frame, text="INCORRECT KEY!",
              bg="#1E1E1E", fg="#FF5722",
              font=("Courier New", 12, "bold")).pack(side="left")
        
        Label(main_frame, 
              text="The key you entered is incorrect.\n\nThe message could not be decrypted.\nPlease make sure you are using the same key the sender used.",
              bg="#1E1E1E", fg="#CCCCCC",
              font=("Courier New", 9), wraplength=380,
              justify="left").pack(pady=(0, 16))
        
        Frame(main_frame, bg="#333333", height=1).pack(fill="x", pady=8)
        
        Label(main_frame, text="What would you like to do?",
              bg="#1E1E1E", fg="#AAAAAA",
              font=("Courier New", 9, "italic")).pack(pady=(8, 12))
        
        bf = Frame(main_frame, bg="#1E1E1E")
        bf.pack(fill="x", pady=(0, 8))
        
        Button(bf, text="TRY AGAIN", width=14,
               bg="#4CAF50", fg="white", font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2",
               command=self._retry).pack(side=LEFT, padx=8)
        Button(bf, text="CANCEL", width=14,
               bg="#555555", fg="white", font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2",
               command=self._cancel).pack(side=LEFT, padx=8)
        
        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (self.winfo_width() // 2)
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (self.winfo_height() // 2)
        self.geometry(f"+{x}+{y}")
        
        self.wait_window(self)
    
    def _retry(self):
        self.choice = "retry"
        self.destroy()
    
    def _cancel(self):
        self.choice = "cancel"
        self.destroy()

class WeakKeyDialog(Toplevel):
    def __init__(self, parent, error_message):
        super().__init__(parent)
        self.title("Key Rejected")
        self.choice = "cancel"
        self.geometry("500x320")
        self.resizable(False, False)
        self.configure(bg="#1E1E1E")
        self.transient(parent)
        self.grab_set()
        
        main_frame = Frame(self, bg="#1E1E1E")
        main_frame.pack(fill=BOTH, expand=True, padx=20, pady=16)
        
        top_frame = Frame(main_frame, bg="#1E1E1E")
        top_frame.pack(fill="x", pady=(0, 12))
        Label(top_frame, text="  X  ", bg="#C62828", fg="white",
              font=("Courier New", 14, "bold"), width=4).pack(side="left", padx=(0, 12))
        Label(top_frame, text="KEY REJECTED",
              bg="#1E1E1E", fg="#FF5722",
              font=("Courier New", 12, "bold")).pack(side="left")
        
        Label(main_frame, text=error_message, bg="#1E1E1E", fg="#CCCCCC",
              font=("Courier New", 9), wraplength=420,
              justify="left").pack(pady=(0, 16))
        
        Frame(main_frame, bg="#333333", height=1).pack(fill="x", pady=8)
        
        Label(main_frame, text="What would you like to do?",
              bg="#1E1E1E", fg="#AAAAAA",
              font=("Courier New", 9, "italic")).pack(pady=(8, 12))
        
        bf = Frame(main_frame, bg="#1E1E1E")
        bf.pack(fill="x", pady=(0, 8))
        
        Button(bf, text="TRY AGAIN", width=14,
               bg="#4CAF50", fg="white", font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2",
               command=self._retry).pack(side=LEFT, padx=8)
        Button(bf, text="CANCEL", width=14,
               bg="#555555", fg="white", font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2",
               command=self._cancel).pack(side=LEFT, padx=8)
        
        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (self.winfo_width() // 2)
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (self.winfo_height() // 2)
        self.geometry(f"+{x}+{y}")
        
        self.wait_window(self)
    
    def _retry(self):
        self.choice = "retry"
        self.destroy()
    
    def _cancel(self):
        self.choice = "cancel"
        self.destroy()

def ask_key_with_retry(parent, title, prompt):
    while True:
        dialog = KeyDialog(parent, title, prompt, show="*")
        key = dialog.result
        if key is None:
            return None
        valid, error_message = validate_key_strength(key)
        if valid:
            return key
        dlg = WeakKeyDialog(parent, error_message)
        if dlg.choice != "retry":
            return None

def get_message(parent, title, prompt):
    dialog = MessageDialog(parent, title, prompt)
    return dialog.result

def get_file_to_hide(parent, title, prompt):
    dialog = FileDialog(parent, title, prompt)
    return dialog.result

class IMG_Stegno:
    def __init__(self, root):
        self.root = root
        self.local_ip = get_local_ip()
        self.root.title(f"B-PIXELS CRYPTOSEC SYSTEM — Your IP: {self.local_ip}")
        self.root.geometry("650x1000")
        self.root.configure(bg="#1E1E1E")
        self.root.resizable(True, True)
        self.root.minsize(600, 900)
        self.password = None
        self.encoded_image_path = None
        self.stop_receiver = None
        self.last_received_image = None
        self.save_dir = SAVE_DIR
        self.hide_mode = "text"
        self.extracted_files = []
        
        try:
            os.makedirs(self.save_dir, exist_ok=True)
            print(f"Save directory created at: {self.save_dir}")
        except Exception as e:
            print(f"Error creating save directory: {e}")
            messagebox.showwarning("Save Directory", 
                                 f"Could not create save directory at:\n{self.save_dir}\n\n"
                                 f"Error: {e}\n\n"
                                 f"Files will be saved to current working directory instead.")
            self.save_dir = os.getcwd()
        
        self.create_widgets()
    
    def create_widgets(self):
        Label(self.root,
              text="B-PIXELS CRYPTOSEC SYSTEM",
              font=("Courier New", 13, "bold"),
              fg="#4CAF50", bg="#1E1E1E").pack(pady=(14, 2))
        
        Label(self.root,
              text="Cryptograph-Based Secure Messaging System with File Hiding",
              font=("Courier New", 8),
              fg="#777777", bg="#1E1E1E").pack()
        
        Label(self.root,
              text=f"Your IP Address: {self.local_ip} (share this with the other laptop)",
              font=("Courier New", 8, "bold"),
              fg="#2196F3", bg="#1E1E1E").pack(pady=(3, 0))
        
        self.image_label = Label(self.root,
                                 text="[ No image selected ]",
                                 fg="#555555", bg="#1E1E1E",
                                 font=("Courier New", 10),
                                 width=60, height=15)
        self.image_label.pack(padx=5, pady=5, fill="both", expand=True)
        
        self.key_status_label = Label(self.root,
                                      text="  Key Status: Not Set",
                                      font=("Courier New", 9),
                                      fg="#FF5722", bg="#1E1E1E")
        self.key_status_label.pack()
        
        self.receive_status_label = Label(self.root,
                                          text="  Receive Status: Off",
                                          font=("Courier New", 9),
                                          fg="#555555", bg="#1E1E1E")
        self.receive_status_label.pack()
        
        mode_frame = Frame(self.root, bg="#1E1E1E")
        mode_frame.pack(pady=5)
        
        Label(mode_frame, text="HIDE MODE:", bg="#1E1E1E", fg="#FF9800",
              font=("Courier New", 9, "bold")).pack(side=LEFT, padx=(0, 10))
        
        self.mode_var = StringVar(value="text")
        Radiobutton(mode_frame, text="Text Message", variable=self.mode_var, value="text",
                   bg="#1E1E1E", fg="#4CAF50", selectcolor="#1E1E1E",
                   font=("Courier New", 9), command=self.change_mode).pack(side=LEFT, padx=5)
        Radiobutton(mode_frame, text="File/Document", variable=self.mode_var, value="file",
                   bg="#1E1E1E", fg="#4CAF50", selectcolor="#1E1E1E",
                   font=("Courier New", 9), command=self.change_mode).pack(side=LEFT, padx=5)
        
        frame = Frame(self.root, bg="#1E1E1E")
        frame.pack(pady=8)
        btn = dict(width=11, height=2,
                   font=("Courier New", 9, "bold"),
                   relief="flat", cursor="hand2")
        Button(frame, text="SET KEY", bg="#4CAF50", fg="white",
               command=self.set_key, **btn).grid(row=0, column=0, padx=5)
        Button(frame, text="ENCODE", bg="#2196F3", fg="white",
               command=self.encode_image, **btn).grid(row=0, column=1, padx=5)
        Button(frame, text="DECODE", bg="#FF5722", fg="white",
               command=self.decode_image, **btn).grid(row=0, column=2, padx=5)
        Button(frame, text="VIEW FILES", bg="#9C27B0", fg="white",
               command=self.view_extracted_files, **btn).grid(row=0, column=3, padx=5)
        Button(frame, text="EXIT", bg="#880000", fg="white",
               command=self.root.destroy, **btn).grid(row=0, column=4, padx=5)
        
        Label(self.root,
              text="── Network Transfer ──",
              font=("Courier New", 7),
              fg="#546E7A", bg="#1E1E1E").pack(pady=(6, 2))
        
        net_frame = Frame(self.root, bg="#1E1E1E")
        net_frame.pack(pady=(0, 2))
        
        Button(net_frame,
               text="  SEND IMAGE (OVER NETWORK)  ",
               bg="#37474F", fg="white",
               width=22, height=1,
               font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2",
               command=self.send_image).grid(row=0, column=0, padx=6, pady=3)
        
        self.recv_btn = Button(net_frame,
               text="  RECEIVE (OVER NETWORK)  ",
               bg="#1B5E20", fg="white",
               width=22, height=1,
               font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2",
               command=self.toggle_receive)
        self.recv_btn.grid(row=0, column=1, padx=6, pady=3)
        
        Label(self.root,
              text="── Email Transfer ──",
              font=("Courier New", 7),
              fg="#546E7A", bg="#1E1E1E").pack(pady=(6, 2))
        
        email_frame = Frame(self.root, bg="#1E1E1E")
        email_frame.pack(pady=(0, 2))
        
        Button(email_frame,
               text="  SEND VIA EMAIL  ",
               bg="#FF9800", fg="white",
               width=22, height=1,
               font=("Courier New", 9, "bold"),
               relief="flat", cursor="hand2",
               command=self.send_via_email).pack(pady=3)
        
        help_text = (
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            "📁 FILE HIDING CAPACITY GUIDE:\n"
            "  • 640x480 image: ~115 KB max file\n"
            "  • 1280x720 image: ~460 KB max file\n"
            "  • 1920x1080 image: ~1 MB max file\n"
            "  • 3840x2160 image: ~4 MB max file\n\n"
            "💡 TIPS:\n"
            "  • Use high-resolution images for larger files\n"
            "  • Compress files (ZIP) before hiding\n"
            "  • PNG format works best, avoid JPEG\n\n"
            "📖 HOW TO USE:\n"
            "  1. Click 'SET KEY' first\n"
            "  2. Select 'Text Message' or 'File/Document'\n"
            "  3. Click 'ENCODE' and choose a cover image\n"
            "  4. Enter your message or select file\n"
            "  5. Send the encoded image via Network/Email\n"
            "  6. Click 'DECODE' with the same key\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        )
        
        Label(self.root,
              text=help_text,
              font=("Courier New", 7),
              fg="#546E7A", bg="#1E1E1E",
              wraplength=600, justify="left").pack(pady=(0, 4))
        
        self.status_label = Label(self.root,
                                  text="Ready. Start by clicking SET KEY.",
                                  font=("Courier New", 9),
                                  fg="#888888", bg="#1E1E1E",
                                  wraplength=600)
        self.status_label.pack(pady=6)
    
    def change_mode(self):
        self.hide_mode = self.mode_var.get()
        if self.hide_mode == "text":
            self.update_status("Mode changed to: Text Message", "#4CAF50")
        else:
            self.update_status("Mode changed to: File/Document (any file type)", "#FF9800")
    
    def update_status(self, msg, colour="#888888"):
        self.status_label.config(text=msg, fg=colour)
        self.root.update_idletasks()
    
    def display_image(self, path):
        try:
            img = Image.open(path)
            target_width = 500
            target_height = 350
            img_width, img_height = img.size
            width_ratio = target_width / img_width
            height_ratio = target_height / img_height
            scale = min(width_ratio, height_ratio)
            new_width = int(img_width * scale)
            new_height = int(img_height * scale)
            resized_img = img.resize((new_width, new_height), Image.Resampling.LANCZOS)
            img_tk = ImageTk.PhotoImage(resized_img)
            self.image_label.config(image=img_tk, text="", width=new_width, height=new_height)
            self.image_label.image = img_tk
        except Exception as e:
            self.update_status(f"Error displaying image: {e}", "#FF5722")
    
    def calculate_capacity(self, image_path):
        img = Image.open(image_path).convert("RGB")
        width, height = img.size
        total_pixels = width * height
        max_bits = total_pixels * 3
        max_bytes = max_bits // 8
        usable_bytes = max_bytes - 100
        return usable_bytes, max_bytes, total_pixels
    
    def set_key(self):
        key = ask_key_with_retry(
            self.root, "Set Secret Key",
            "Enter your secret key.\n"
            "Every character will appear as * on screen\n"
            "so nearby people cannot see what you type.\n\n"
            "Requirements:\n"
            "  * Minimum 8 characters total\n"
            "  * At least one letter (a-z or A-Z)\n"
            "  * At least one number (0-9)\n"
            "  * At least one symbol (@ # $ % ! & * etc.)\n\n"
            "Both laptops must use the EXACT same key."
        )
        if key is None:
            self.update_status("Key entry cancelled.", "#FF5722")
            return
        self.password = key
        self.key_status_label.config(
            text=f"  Key Status: Set ({len(key)} chars | XOR Encryption Active)",
            fg="#4CAF50"
        )
        self.update_status(f"Key set. XOR encryption ready. Now click ENCODE.", "#4CAF50")
    
    def format_file_size(self, size_bytes):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} TB"
    
    def encode_image(self):
        if self.password is None:
            messagebox.showwarning("Key Not Set", "Please click 'SET KEY' first.")
            return
        
        file = filedialog.askopenfilename(
            title="Select Cover Image",
            filetypes=[("PNG Images", "*.png"), ("BMP Images", "*.bmp"), ("JPG Images", "*.jpg")]
        )
        if not file:
            return
        
        self.display_image(file)
        
        if self.hide_mode == "text":
            message = get_message(
                self.root, "Enter Secret Message",
                "Type your secret message below.\n"
                "Characters appear as * for privacy.\n"
                "Click 'Show Message' to verify what you typed before sending.\n\n"
                "Press OK when done."
            )
            
            if not message:
                self.update_status("Encoding cancelled — no message entered.", "#FF5722")
                return
            
            full_data = VERIFY_TAG + TEXT_PREFIX + message
            
            encrypted = encrypt_message(full_data, self.password)
            data_type = "text message"
            
            self.update_status(f"Text message encrypted (length: {len(encrypted)} chars)", "#FF9800")
            
        else:
            file_path = get_file_to_hide(
                self.root, "Select File to Hide",
                "Select any file to hide inside the image.\n\n"
                "Supported: PDF, DOCX, TXT, ZIP, images, executables, etc.\n"
                "The file will be encrypted and hidden in the image.\n\n"
                "⚠️ WARNING: Large files may not fit in small images!"
            )
            
            if not file_path:
                self.update_status("Encoding cancelled — no file selected.", "#FF5722")
                return
            
            file_size = os.path.getsize(file_path)
            capacity, _, _ = self.calculate_capacity(file)
            estimated_encoded_size = int(file_size * 1.35) + 100
            
            if estimated_encoded_size > capacity:
                response = messagebox.askyesno(
                    "File Too Large!",
                    f"File size: {file_size/1024:.1f} KB\n"
                    f"Image capacity: {capacity/1024:.1f} KB\n\n"
                    f"Your file is too large to hide in this image!\n\n"
                    f"Would you like to select a DIFFERENT (larger) image?"
                )
                
                if response:
                    new_file = filedialog.askopenfilename(
                        title="Select a LARGER Cover Image",
                        filetypes=[("PNG Images", "*.png"), ("BMP Images", "*.bmp")]
                    )
                    if new_file:
                        file = new_file
                        self.display_image(file)
                    else:
                        return
                else:
                    return
            
            try:
                with open(file_path, 'rb') as f:
                    file_data = f.read()
                
                file_name = os.path.basename(file_path)
                size_str = self.format_file_size(file_size)
                
                file_b64 = base64.b64encode(file_data).decode('utf-8')
                file_metadata = f"{file_name}:{file_size}"
                
                full_data = VERIFY_TAG + FILE_PREFIX + file_metadata + "|" + file_b64
                
                encrypted = encrypt_message(full_data, self.password)
                data_type = f"file ({file_name}, {size_str})"
                
                self.update_status(f"File loaded: {file_name} ({size_str}) - encoding...", "#FF9800")
                
            except Exception as e:
                messagebox.showerror("File Error", f"Could not read file:\n{e}")
                self.update_status(f"File encoding failed: {e}", "#FF5722")
                return
        
        try:
            output_path = encode_stegano(file, encrypted)
            self.encoded_image_path = output_path
            self.update_status(f"Encoded! Saved as: {os.path.basename(output_path)}", "#4CAF50")
            messagebox.showinfo(
                "Encoding Successful",
                f"The {data_type} has been hidden inside the image.\n\n"
                f"Saved as:\n{output_path}\n\n"
                f"To send over the network:\n"
                f"  1. Click 'SEND IMAGE (OVER NETWORK)' and enter the receiver's IP\n"
                f"  2. The receiver must click 'RECEIVE (OVER NETWORK)'\n\n"
                f"Or click 'SEND VIA EMAIL' to email the encoded image.\n\n"
                f"IMPORTANT: Do NOT convert to JPEG — it destroys the hidden data."
            )
        except Exception as e:
            messagebox.showerror("Encoding Error", str(e))
            self.update_status(f"Encoding failed: {e}", "#FF5722")
    
    def _verify_key_for_file_open(self, parent_window):

        if self.password is None:
            messagebox.showerror(
                "No Key Set",
                "No key is currently set.\n\n"
                "Please click SET KEY on the main screen first,\n"
                "then try opening the file again.",
                parent=self.root
            )
            return False

        while True:
            dialog = KeyDialog(
                self.root,
                "\U0001f510 Key Required to Open File",
                "This file is protected.\n\n"
                "Enter the secret key to open the selected file.\n"
                "Every character will appear as * for privacy.\n\n"
                "You must use the same key that was used to decode this file.",
                show="*"
            )
            entered_key = dialog.result

            if entered_key is None:
                return False

            entered_key = entered_key.strip()

            valid, error_msg = validate_key_strength(entered_key)
            if not valid:
                dlg = WeakKeyDialog(self.root, error_msg)
                if dlg.choice == "retry":
                    continue
                else:
                    return False

            if entered_key == self.password.strip():
                return True
            else:
                dlg = WrongKeyDialog(self.root)
                if dlg.choice == "retry":
                    continue
                else:
                    return False

    def view_extracted_files(self):
        if not self.extracted_files:
            if os.path.exists(self.save_dir):
                files = [f for f in os.listdir(self.save_dir) if os.path.isfile(os.path.join(self.save_dir, f))]
                if files:
                    self.extracted_files = [os.path.join(self.save_dir, f) for f in files]
                else:
                    messagebox.showinfo("No Files", "No extracted files found. Decode an image first to extract files.")
                    return
            else:
                messagebox.showinfo("No Files", "No extracted files found. Decode an image first to extract files.")
                return
        
        browser = Toplevel(self.root)
        browser.title("Extracted Files - B-PIXELS")
        browser.geometry("700x500")
        browser.configure(bg="#1E1E1E")
        browser.transient(self.root)
        browser.grab_set()
        
        Label(browser, text="Extracted Files", font=("Courier New", 12, "bold"),
              fg="#4CAF50", bg="#1E1E1E").pack(pady=10)
        
        list_frame = Frame(browser, bg="#1E1E1E")
        list_frame.pack(fill=BOTH, expand=True, padx=20, pady=10)
        
        scrollbar = Scrollbar(list_frame)
        scrollbar.pack(side=RIGHT, fill=Y)
        
        file_listbox = Listbox(list_frame, font=("Courier New", 10), bg="#2D2D2D", fg="#4CAF50",
                                selectmode=SINGLE, yscrollcommand=scrollbar.set, height=15)
        file_listbox.pack(side=LEFT, fill=BOTH, expand=True)
        scrollbar.config(command=file_listbox.yview)
        
        for file_path in self.extracted_files:
            if os.path.exists(file_path):
                file_name = os.path.basename(file_path)
                file_size = os.path.getsize(file_path)
                size_str = self.format_file_size(file_size)
                file_listbox.insert(END, f"{file_name} ({size_str})")
                file_listbox.file_paths = getattr(file_listbox, 'file_paths', [])
                file_listbox.file_paths.append(file_path)
        
        btn_frame = Frame(browser, bg="#1E1E1E")
        btn_frame.pack(pady=10)
        
        def open_selected():
            selection = file_listbox.curselection()
            if not selection:
                return
            idx = selection[0]
            file_path = file_listbox.file_paths[idx]
            file_name = os.path.basename(file_path)
            if not self._verify_key_for_file_open(browser):
                self.update_status("File access denied — incorrect key.", "#FF5722")
                return
            self.update_status(f"Key verified. Opening: {file_name}", "#4CAF50")
            FileViewerDialog(browser, file_path, file_name)
        
        def delete_selected():
            selection = file_listbox.curselection()
            if selection:
                idx = selection[0]
                file_path = file_listbox.file_paths[idx]
                if messagebox.askyesno("Delete File", f"Are you sure you want to delete {os.path.basename(file_path)}?"):
                    try:
                        os.remove(file_path)
                        file_listbox.delete(idx)
                        file_listbox.file_paths.pop(idx)
                        self.extracted_files.remove(file_path)
                        messagebox.showinfo("Success", "File deleted successfully!")
                    except Exception as e:
                        messagebox.showerror("Error", f"Could not delete file: {e}")
        
        Button(btn_frame, text="📂 Open Selected", bg="#4CAF50", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=open_selected).pack(side=LEFT, padx=5)
        
        Button(btn_frame, text="🗑 Delete Selected", bg="#F44336", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=delete_selected).pack(side=LEFT, padx=5)
        
        Button(btn_frame, text="📁 Open Folder", bg="#2196F3", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=lambda: self.open_file_location(self.save_dir)).pack(side=LEFT, padx=5)
        
        Button(btn_frame, text="Close", bg="#555555", fg="white",
               font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
               command=browser.destroy).pack(side=LEFT, padx=5)
    
    def open_file_location(self, path):
        try:
            if platform.system() == "Windows":
                os.startfile(path)
            elif platform.system() == "Darwin":
                subprocess.run(["open", path])
            else:
                subprocess.run(["xdg-open", path])
        except Exception as e:
            messagebox.showerror("Error", f"Could not open folder: {e}")
    
    def decode_image(self):
        file = None
        if hasattr(self, 'last_received_image') and self.last_received_image and os.path.exists(self.last_received_image):
            file = self.last_received_image
            self.update_status(f"Using most recently received image: {os.path.basename(file)}", "#2196F3")
        else:
            file = filedialog.askopenfilename(
                title="Select Encoded Image to Decode",
                filetypes=[("PNG Images", "*.png")]
            )
        if not file:
            return
        
        self.display_image(file)
        self.update_status(f"Image selected: {os.path.basename(file)}", "#2196F3")
        
        while True:
            key = ask_key_with_retry(
                self.root, "Enter Decryption Key",
                "Enter the secret key to decrypt the hidden content.\n"
                "Every character will appear as * on screen for privacy.\n\n"
                "Must be the EXACT same key the sender used."
            )
            if key is None:
                self.update_status("Decoding cancelled.", "#FF5722")
                return
            
            self.update_status(f"Extracting hidden data from image...", "#4CAF50")
            
            try:
                extracted_encrypted = decode_stegano(file)
                if not extracted_encrypted:
                    messagebox.showerror(
                        "Decoding Failed",
                        "No hidden content was found in this image.\n"
                        "Make sure you selected the correct encoded image."
                    )
                    return
                
                self.update_status(f"Decrypting with XOR...", "#4CAF50")
                
                try:
                    decrypted = decrypt_message(extracted_encrypted, key)
                    self.update_status(f"Decryption successful! Checking verification tag...", "#4CAF50")
                except Exception as e:
                    self.update_status(f"Decryption failed: {e}", "#FF5722")
                    dlg = WrongKeyDialog(self.root)
                    if dlg.choice == "retry":
                        continue
                    else:
                        self.update_status("Decoding cancelled.", "#FF5722")
                        return
                
                if not decrypted.startswith(VERIFY_TAG):
                    self.update_status(f"Verification failed! Wrong key or corrupted data.", "#FF5722")
                    dlg = WrongKeyDialog(self.root)
                    if dlg.choice == "retry":
                        continue
                    else:
                        self.update_status("Decoding cancelled.", "#FF5722")
                        return
                
                content = decrypted[len(VERIFY_TAG):]
                self.update_status(f"Verification passed! Processing content...", "#4CAF50")
                
                if content.startswith(FILE_PREFIX):
                    content_without_prefix = content[len(FILE_PREFIX):]
                    
                    if '|' not in content_without_prefix:
                        messagebox.showerror("Decoding Error", "Corrupted file data format.")
                        return
                    
                    metadata, file_b64 = content_without_prefix.split('|', 1)
                    
                    if ':' not in metadata:
                        messagebox.showerror("Decoding Error", "Corrupted file metadata.")
                        return
                    
                    file_name, file_size_str = metadata.split(':', 1)
                    
                    try:
                        file_data = base64.b64decode(file_b64)
                        
                        if len(file_data) != int(file_size_str):
                            self.update_status(f"Warning: File size mismatch", "#FF9800")
                        
                        save_path = os.path.join(self.save_dir, file_name)
                        
                        counter = 1
                        original_path = save_path
                        while os.path.exists(save_path):
                            name, ext = os.path.splitext(original_path)
                            save_path = f"{name}_{counter}{ext}"
                            counter += 1
                        
                        with open(save_path, 'wb') as f:
                            f.write(file_data)
                        
                        self.extracted_files.append(save_path)
                        
                        size_str = self.format_file_size(len(file_data))
                        self.update_status(f"File extracted and saved successfully!", "#4CAF50")
                        
                        choice = messagebox.askyesnocancel(
                            "File Extracted Successfully!",
                            f"The hidden file has been extracted:\n\n"
                            f"Name: {file_name}\n"
                            f"Size: {size_str}\n"
                            f"Saved to: {save_path}\n\n"
                            f"Would you like to VIEW/OPEN this file now?\n\n"
                            f"Yes = Open file\n"
                            f"No = Open folder\n"
                            f"Cancel = Nothing"
                        )
                        
                        if choice is True:
                            if self._verify_key_for_file_open(self.root):
                                self.update_status(f"Key verified. Opening: {file_name}", "#4CAF50")
                                FileViewerDialog(self.root, save_path, file_name)
                            else:
                                self.update_status("File access denied — incorrect key.", "#FF5722")
                        elif choice is False:
                            self.open_file_location(self.save_dir)
                        
                    except Exception as e:
                        messagebox.showerror("File Extraction Error", f"Could not save file:\n{e}")
                        self.update_status(f"File extraction failed: {e}", "#FF5722")
                    
                elif content.startswith(TEXT_PREFIX):
                    original = content[len(TEXT_PREFIX):]
                    self.update_status("Message extracted and decrypted successfully!", "#4CAF50")
                    messagebox.showinfo("Hidden Message Revealed", f"The hidden message is:\n\n{original}")
                else:
                    messagebox.showinfo("Hidden Content Revealed", f"The hidden content is:\n\n{content}")
                
                break
                
            except Exception as e:
                messagebox.showerror("Decoding Error", f"Could not decode image:\n{e}")
                self.update_status(f"Decoding failed: {e}", "#FF5722")
                return
    
    def toggle_receive(self):
        if self.stop_receiver is None:
            try:
                self.stop_receiver = start_tcp_receiver(on_received_callback=self._image_received)
                self.recv_btn.config(text="  STOP RECEIVING  ", bg="#B71C1C")
                self.receive_status_label.config(
                    text=f"  Receive Status: ON — Listening on port {TCP_PORT}",
                    fg="#4CAF50"
                )
                self.update_status(f"Ready to receive. Waiting for sender to connect...", "#4CAF50")
            except Exception as e:
                messagebox.showerror("Error", f"Could not start receiver:\n{e}")
        else:
            self.stop_receiver.set()
            self.stop_receiver = None
            self.last_received_image = None
            self.recv_btn.config(text="  RECEIVE (OVER NETWORK)  ", bg="#1B5E20")
            self.receive_status_label.config(text="  Receive Status: Off", fg="#555555")
            self.update_status("Receiving stopped.", "#888888")
    
    def _image_received(self, save_path):
        if save_path is None:
            self.root.after(0, lambda: self.update_status("Receive error — image may be incomplete.", "#FF5722"))
            return
        self.root.after(0, lambda p=save_path: self._on_image_arrived(p))
    
    def _on_image_arrived(self, save_path):
        self.last_received_image = save_path
        self.display_image(save_path)
        self.receive_status_label.config(text=f"  Received: {os.path.basename(save_path)}", fg="#4CAF50")
        self.update_status(f"Image received and saved to: {self.save_dir} | Click DECODE to extract hidden content.", "#4CAF50")
        messagebox.showinfo(
            "Image Received!",
            f"An encoded image has arrived successfully!\n\n"
            f"Saved to:\n{save_path}\n\n"
            f"Click DECODE to extract and read the hidden content.\n"
            f"Use the same key the sender used."
        )
    
    def send_via_email(self):
        if not self.encoded_image_path or not os.path.exists(self.encoded_image_path):
            file = filedialog.askopenfilename(
                title="Select Encoded PNG to Send via Email",
                filetypes=[("PNG Images", "*.png")]
            )
            if not file:
                return
            self.encoded_image_path = file
        
        EmailDialog(self.root, self.encoded_image_path)
    
    def send_image(self):
        if not self.encoded_image_path or not os.path.exists(self.encoded_image_path):
            file = filedialog.askopenfilename(
                title="Select Encoded PNG to Send",
                filetypes=[("PNG Images", "*.png")]
            )
            if not file:
                return
            self.encoded_image_path = file
        
        dialog = KeyDialog(
            self.root, "Enter Receiver's IP Address",
            "Enter the IP address of the RECEIVER's laptop.\n\n"
            "IMPORTANT: The receiver must have clicked\n"
            "'RECEIVE (OVER NETWORK)' before you send.\n\n"
            f"Your own IP is: {self.local_ip}\n\n"
            "Ask the receiver for their IP address shown at the top of their app.",
            show=""
        )
        target_ip = dialog.result
        
        if not target_ip:
            return
        
        target_ip = target_ip.strip()
        self.update_status(f"Connecting to {target_ip} ...", "#FF9800")
        
        def _send():
            try:
                send_image_tcp(self.encoded_image_path, target_ip)
                self.root.after(0, lambda: [
                    self.update_status(f"Image sent to {target_ip} successfully!", "#4CAF50"),
                    messagebox.showinfo(
                        "Transfer Successful",
                        f"The encoded image was sent to {target_ip}.\n\n"
                        f"It has been saved automatically on the receiver's laptop\n"
                        f"in their Desktop/BPixelsReceived folder.\n\n"
                        f"They can now click DECODE to extract the hidden content."
                    )
                ])
            except ConnectionRefusedError:
                self.root.after(0, lambda: [
                    self.update_status("Send failed — receiver not ready.", "#FF5722"),
                    messagebox.showerror(
                        "Receiver Not Ready",
                        f"Could not connect to {target_ip}.\n\n"
                        f"Make sure the receiver has clicked\n"
                        f"'RECEIVE (OVER NETWORK)' before you send.\n\n"
                        f"Also confirm their IP is correct: {target_ip}"
                    )
                ])
            except Exception as e:
                self.root.after(0, lambda: [
                    self.update_status(f"Send failed: {e}", "#FF5722"),
                    messagebox.showerror(
                        "Send Failed",
                        f"Could not send the image.\n\n"
                        f"Make sure:\n"
                        f"  1. Both laptops are on the same Wi-Fi or LAN\n"
                        f"  2. The receiver clicked 'RECEIVE (OVER NETWORK)' first\n"
                        f"  3. The IP address is correct: {target_ip}\n\n"
                        f"Error: {e}"
                        
                    )
                ])
        
        threading.Thread(target=_send, daemon=True).start()

if __name__ == "__main__":
    root = Tk()
    app = IMG_Stegno(root)
    root.mainloop()