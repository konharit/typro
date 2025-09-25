from flask import Blueprint, render_template, request, flash
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64
import re

crypto_bp = Blueprint('crypto', __name__)

def is_valid_base64(s):
    """Check if a string is valid base64"""
    try:
        if isinstance(s, str):
            # Check if string is valid base64
            if re.match('^[A-Za-z0-9+/]*={0,2}$', s):
                base64.b64decode(s)
                return True
        return False
    except Exception:
        return False

def pad(s):
    return s + (AES.block_size - len(s) % AES.block_size) * chr(AES.block_size - len(s) % AES.block_size)

def unpad(s):
    return s[:-ord(s[-1])]

def aes_encrypt(plain_text, key):
    key = key.ljust(16)[:16].encode()
    cipher = AES.new(key, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(plain_text).encode())
    iv = base64.b64encode(cipher.iv).decode('utf-8')
    ct = base64.b64encode(ct_bytes).decode('utf-8')
    return iv, ct

def aes_decrypt(iv, ct, key):
    try:
        key = key.ljust(16)[:16].encode()
        iv = base64.b64decode(iv)
        ct = base64.b64decode(ct)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted_bytes = cipher.decrypt(ct)
        decrypted_text = decrypted_bytes.decode('utf-8')
        pt = unpad(decrypted_text)
        return pt
    except Exception as e:
        raise Exception(f"Decryption failed: {str(e)}")

@crypto_bp.route('/crypto', methods=['GET', 'POST'])
def crypto_home():
    result = None
    error = None
    decrypt_fields_display = 'none'
    
    if request.method == 'POST':
        action = request.form.get('action')
        key = request.form.get('key', '').strip()
        
        if not key:
            error = 'Key is required.'
        else:
            try:
                if action == 'encrypt':
                    text = request.form.get('text', '').strip()
                    if not text:
                        error = 'Text is required for encryption.'
                    else:
                        iv, ct = aes_encrypt(text, key)
                        result = f"IV: {iv}<br>Ciphertext: {ct}"
                        
                elif action == 'decrypt':
                    decrypt_fields_display = 'block'
                    iv = request.form.get('iv', '').strip()
                    ct = request.form.get('ciphertext', '').strip()
                    
                    if not iv or not ct:
                        error = 'Both IV and ciphertext are required for decryption.'
                    elif not is_valid_base64(iv):
                        error = 'Invalid IV format. Must be valid base64.'
                    elif not is_valid_base64(ct):
                        error = 'Invalid ciphertext format. Must be valid base64.'
                    else:
                        pt = aes_decrypt(iv, ct, key)
                        result = f"Plaintext: {pt}"
                        
            except Exception as e:
                error = f"Error: {str(e)}"
                if action == 'decrypt':
                    decrypt_fields_display = 'block'
    
    return render_template('crypto.html', result=result, error=error, decrypt_fields_display=decrypt_fields_display)
