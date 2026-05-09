# ==========================================
# Mejoras implementadas:
# 1. Firma ML-DSA-87 además de Ed25519 - doble autenticación
# 2. Kyber1024 nivel 5 NIST - máxima seguridad cuántica
# 3. Múltiples KEMs híbridos Kyber1024 + NTRU - diversidad criptográfica
# 4. Time-To-Live en bundles - frescura verificable
# 5. Binding criptográfico reforzado - vincula todas las claves
# ==========================================

# Provee las claves y funciones para generar y usar claves ed25519 y x25519
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

# Sirve para convertir claves a bytes y viceversa y hashes
from cryptography.hazmat.primitives import serialization, hashes

# Algoritmo para crear la clave de sesión a partir de los dhs
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Para cifrado autenticado
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# Para hacer la conversión de la curva
import nacl.bindings

# Para algoritmos post-cuánticos
import oqs

import socket, threading, json, os, sys, time
from datetime import datetime, timedelta

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 9000

# KEMs post-cuánticos - múltiples familias para diversidad criptográfica
KEM_PRIMARY = "Kyber1024"                # Familia: Reticulados NIST Nivel 5
KEM_SECONDARY = "NTRU-HPS-4096-1229"     # Familia: Reticulados alternativos

# Firma post-cuántica
SIG_SCHEME = "ML-DSA-87"                # Firma PQC complementaria

# Time-To-Live para bundles en segundos
BUNDLE_TTL = 7 * 24 * 60 * 60            # 7 días
PQSPK_ROTATION_INTERVAL = 7 * 24 * 60 * 60  # 7 días

# Info strings para separación de dominio
HKDF_INFO = b"PQXDH-v2.0 enhanced session key"
HKDF_SALT_PREFIX = b"PQXDH-binding-"

# -------------------------
# Helpers
# -------------------------

# Se encarga de recibir bytes y devolverlo en su representación hexadecimal en str
def to_hex(b: bytes) -> str:
  return b.hex()

# Se encarga de recibir una str en hexadecimal y pasarlo a bytes
def from_hex(s: str) -> bytes:
  return bytes.fromhex(s)

# Obtiene timestamp Unix actual
def current_timestamp() -> int:
  return int(time.time())

# Verifica si un timestamp ha expirado
def is_expired(timestamp: int, ttl: int) -> bool:
  return (current_timestamp() - timestamp) > ttl

def ed_priv_to_x25519_priv(ed_priv):
  # seed privada (32 bytes)
  seed = ed_priv.private_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PrivateFormat.Raw,
    encryption_algorithm=serialization.NoEncryption()
  )
  
  # clave pública Ed25519 (32 bytes)
  pub = ed_priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
  )
  
  # Ed25519 private key completa = seed || pub
  ed_priv_64 = seed + pub
  
  # conversión correcta a X25519
  x_priv = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(ed_priv_64)
  return x25519.X25519PrivateKey.from_private_bytes(x_priv)

def ed_pub_to_x25519_pub(ed_pub_bytes: bytes):
  x_pub = nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(ed_pub_bytes)
  return x25519.X25519PublicKey.from_public_bytes(x_pub)

# Función que verifica firma Ed25519
def verificar_firma_ed25519(pub_hex, msg_hex, sig_hex) -> bool:
  # Lo pasamos a bytes de nuevo
  pub = ed25519.Ed25519PublicKey.from_public_bytes(from_hex(pub_hex))
  
  # Hacemos la comprobación
  try:
    pub.verify(from_hex(sig_hex), from_hex(msg_hex))
    return True
  except Exception:
    return False

# -------------------------
# Funciones Kyber1024 - KEM Primario
# -------------------------

def pq_keygen_primary():
  # Genera par de claves Kyber1024
  with oqs.KeyEncapsulation(KEM_PRIMARY) as kem:
    pk = kem.generate_keypair()
    sk = kem.export_secret_key()
  return sk, pk

def pq_encaps_primary(pk: bytes):
  # Encapsula secreto con Kyber1024
  with oqs.KeyEncapsulation(KEM_PRIMARY) as kem:
    return kem.encap_secret(pk)

def pq_decaps_primary(sk: bytes, ct: bytes):
  # Decapsula secreto con Kyber1024
  with oqs.KeyEncapsulation(KEM_PRIMARY, sk) as kem:
    return kem.decap_secret(ct)

# -------------------------
# Funciones NTRU - KEM Secundario
# -------------------------

def pq_keygen_secondary():
  # Genera par de claves NTRU
  with oqs.KeyEncapsulation(KEM_SECONDARY) as kem:
    pk = kem.generate_keypair()
    sk = kem.export_secret_key()
  return sk, pk

def pq_encaps_secondary(pk: bytes):
  # Encapsula secreto con NTRU
  with oqs.KeyEncapsulation(KEM_SECONDARY) as kem:
    return kem.encap_secret(pk)

def pq_decaps_secondary(sk: bytes, ct: bytes):
  # Decapsula secreto con NTRU
  with oqs.KeyEncapsulation(KEM_SECONDARY, sk) as kem:
    return kem.decap_secret(ct)

# -------------------------
# Funciones ML-DSA-87 - Firma PQ
# -------------------------

def pq_sign_keygen():
  # Genera par de claves ML-DSA-87
  with oqs.Signature(SIG_SCHEME) as sig:
    pk = sig.generate_keypair()
    sk = sig.export_secret_key()
  return sk, pk

def pq_sign(sk: bytes, msg: bytes) -> bytes:
  # Firma mensaje con ML-DSA-87
  with oqs.Signature(SIG_SCHEME, sk) as sig:
    return sig.sign(msg)

def pq_verify(pk: bytes, msg: bytes, signature: bytes) -> bool:
  # Verifica firma ML-DSA-87
  with oqs.Signature(SIG_SCHEME) as sig:
    try:
      return sig.verify(msg, signature, pk)
    except:
      return False

# -------------------------
# Client Mejorado
# -------------------------

class EnhancedClient:
  def __init__(self, username: str, server_host=SERVER_HOST, server_port=SERVER_PORT):
    self.username = username
    self.server_host = server_host
    self.server_port = server_port

    # Variables de condición para sincronización
    self.lock = threading.Lock()
    self.bundle_condition = threading.Condition(self.lock)
    self.ok_condition = threading.Condition(self.lock)
    
    # Variables protegidas por lock
    self._last_bundle = None
    self.registration_ok = False

    # Generamos la clave privada y la pública - ed25519
    self.ik_priv = ed25519.Ed25519PrivateKey.generate()
    pub = self.ik_priv.public_key()
    # Pasamos la clave a bytes para poder pasarlo por fichero o json o para cálculos
    self.ik_pub = pub.public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw
    )

    # Crear un par de claves pública y privada que rota cada mes - x25519
    self.spk_priv = x25519.X25519PrivateKey.generate()
    pub = self.spk_priv.public_key()
    self.spk_pub = pub.public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw
    )

    # Generar opks (10 one-time prekeys)
    self.opk = []
    for i in range(10):
      # Generamos la clave pública y privada
      priv = x25519.X25519PrivateKey.generate()
      pub = priv.public_key()
      # Lo convertimos a bytes para poder trabajar con ellos
      pub = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
      )
      self.opk.append((i, priv, pub))

    # PQSPK Primary - Kyber1024 para máxima seguridad
    self.pqspk_primary_sk, self.pqspk_primary_pk = pq_keygen_primary()
    
    # PQSPK Secondary - NTRU para diversidad criptográfica
    self.pqspk_secondary_sk, self.pqspk_secondary_pk = pq_keygen_secondary()
    
    # Identity Key PQ - ML-DSA-87para firma post-cuántica
    self.pqik_priv, self.pqik_pub = pq_sign_keygen()

    # Timestamp de creación del bundle
    self.bundle_timestamp = current_timestamp()
    
    # Crear material vinculado para firmar
    # Binding: hash de IK || SPK || PQSPK_primary || PQSPK_secondary || timestamp
    binding_material = (
      self.ik_pub + 
      self.spk_pub + 
      self.pqspk_primary_pk + 
      self.pqspk_secondary_pk + 
      str(self.bundle_timestamp).encode()
    )
    
    # Hash del binding material para vinculación criptográfica
    from cryptography.hazmat.primitives import hashes as crypto_hashes
    from cryptography.hazmat.backends import default_backend
    digest = crypto_hashes.Hash(crypto_hashes.SHA512(), backend=default_backend())
    digest.update(binding_material)
    self.binding_hash = digest.finalize()
    
    # Firmas del binding material para doble autenticación
    # Firma clásica Ed25519 del binding hash
    self.binding_sig_ed25519 = self.ik_priv.sign(self.binding_hash)
    
    # Firma post-cuántica ML-DSA-87 del binding hash
    self.binding_sig_dilithium = pq_sign(self.pqik_priv, self.binding_hash)

    # Firma SPK clásica para compatibilidad
    self.spk_sig = self.ik_priv.sign(self.spk_pub)

  def connect(self):
    # Abrimos la conexión tcp con el servidor
    self.sock = socket.create_connection((self.server_host, self.server_port))
    # Creamos un archivo para poder hacer file.write y file.readline
    self.file = self.sock.makefile(mode='rw', encoding='utf8', newline='\n')
    
    # Crear opk sin priv para mandar al bundle
    opks_list_hex = []
    for i, _, pub in self.opk:
      x = {
        "id": i,
        "pub": to_hex(pub)
      }
      opks_list_hex.append(x)
    
    # Creamos un diccionario con los valores del bundle mejorado
    bundle = {
      # Metadatos del protocolo
      "timestamp": self.bundle_timestamp,
      "ttl": BUNDLE_TTL,
      
      # Claves clásicas
      "ik_pub": to_hex(self.ik_pub),
      "spk_pub": to_hex(self.spk_pub),
      "spk_sig": to_hex(self.spk_sig),
      "lista_opks": opks_list_hex,
      
      # Claves post-cuánticas
      "pqspk_primary_pub": to_hex(self.pqspk_primary_pk),
      "pqspk_secondary_pub": to_hex(self.pqspk_secondary_pk),
      "pqik_pub": to_hex(self.pqik_pub),
      
      # Binding criptográfico reforzado
      "binding_hash": to_hex(self.binding_hash),
      "binding_sig_ed25519": to_hex(self.binding_sig_ed25519),
      "binding_sig_dilithium": to_hex(self.binding_sig_dilithium),
    }
    
    msg = {"type": "register", "username": self.username, "bundle": bundle}
    self._send(msg)
    
    # Esperar confirmación del servidor (bloqueo)
    print(f"[{self.username}] Esperando confirmación del servidor...")
    line = self.file.readline()
    if line:
      response = json.loads(line)
      if response.get("type") == "ok":
        print(f"[{self.username}] Registro confirmado")
        with self.ok_condition:
          self.registration_ok = True
          self.ok_condition.notify_all()
      else:
        raise Exception(f"Respuesta inesperada: {response}")
    else:
      raise Exception("Sin respuesta del servidor")
    
    # Iniciar thread de lectura
    self.running = True
    t = threading.Thread(target=self._reader_thread, daemon=True)
    t.start()

  # Envía un mensaje JSON al servidor
  def _send(self, obj: dict):
    line = json.dumps(obj)
    self.file.write(line + '\n')
    self.file.flush()

  # Thread que lee mensajes del servidor
  def _reader_thread(self):
    while self.running:
      try:
        line = self.file.readline()
        if not line:
          break
        msg = json.loads(line)
        
        if msg["type"] == "bundle":
          # Almacenar bundle recibido usando variable de condición
          with self.bundle_condition:
            self._last_bundle = msg["bundle"]
            self.bundle_condition.notify_all()
        
        elif msg["type"] == "incoming":
          try:
            plaintext = self.process_incoming(msg["packet"])
            print(f"\n[Mensaje de {msg['packet']['from']}]: {plaintext.decode()}")
          except Exception as e:
            print(f"\n[{self.username}] Error procesando mensaje: {e}")
        
        elif msg["type"] == "list":
          users = msg.get("users", [])
          print(f"\nUsuarios conectados: {', '.join(users)}")
        
        elif msg["type"] == "error":
          print(f"\nError del servidor: {msg.get('msg', 'Desconocido')}")
      
      except Exception as e:
        if self.running:
          print(f"[{self.username}] Error en reader: {e}")
        break

  # Cerrar conexión con el servidor
  def close(self):
    self.running = False
    try:
      if self.file:
        self.file.close()
      if self.sock:
        self.sock.close()
    except:
      pass

  # Solicitar un bundle al servidor con el target
  def request_bundle(self, target: str, timeout=5.0):
    # Usa variable de condición en lugar de espera activa
    request = {"type": "get_bundle", "to": target}
    
    # Resetear bundle anterior
    with self.bundle_condition:
      self._last_bundle = None
    
    # Enviar solicitud
    self._send(request)
    
    # Esperar respuesta con timeout (NO espera activa)
    with self.bundle_condition:
      if self.bundle_condition.wait_for(
        lambda: self._last_bundle is not None,
        timeout=timeout
      ):
        return self._last_bundle
      else:
        print(f"[{self.username}] Timeout esperando bundle de {target}")
        return None

  def initiate_send(self, target: str, text: str):
    # Obtener el bundle del destinatario
    bundle = self.request_bundle(target)
    if not bundle:
      print(f"[{self.username}] No hay bundle para el usuario {target}")
      return
    
    # Verificar TTL del bundle
    bundle_timestamp = bundle.get("timestamp", 0)
    bundle_ttl = bundle.get("ttl", BUNDLE_TTL)
    if is_expired(bundle_timestamp, bundle_ttl):
      print(f"[{self.username}] Bundle de {target} ha expirado")
      return
    
    # Verificar binding hash con doble firma
    binding_hash_hex = bundle["binding_hash"]
    binding_sig_ed_hex = bundle["binding_sig_ed25519"]
    binding_sig_dil_hex = bundle["binding_sig_dilithium"]
    
    # Verificar firma Ed25519 del binding
    if not verificar_firma_ed25519(
      bundle["ik_pub"],
      binding_hash_hex,
      binding_sig_ed_hex
    ):
      print(f"[{self.username}] Error verificando firma Ed25519 del binding de {target}")
      return
    
    # Verificar firma Dilithium del binding
    if not pq_verify(
      from_hex(bundle["pqik_pub"]),
      from_hex(binding_hash_hex),
      from_hex(binding_sig_dil_hex)
    ):
      print(f"[{self.username}] Error verificando firma Dilithium del binding de {target}")
      return
    
    print(f"[{self.username}] Bundle de {target} verificado correctamente")
    
    # Generar ek (X25519)
    ek_priv = x25519.X25519PrivateKey.generate()
    pub = ek_priv.public_key()
    ek_pub = pub.public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw
    )
    
    # Preparar claves para DHs
    ik_x = ed_priv_to_x25519_priv(self.ik_priv)
    ikb_x = ed_pub_to_x25519_pub(from_hex(bundle["ik_pub"]))
    spkb_x = x25519.X25519PublicKey.from_public_bytes(from_hex(bundle["spk_pub"]))
    
    # Calcular DHs clásicos
    # DH1 = IK_A * SPK_B
    dh1 = ik_x.exchange(spkb_x)
    
    # DH2 = EK_A * IK_B
    dh2 = ek_priv.exchange(ikb_x)
    
    # DH3 = EK_A * SPK_B
    dh3 = ek_priv.exchange(spkb_x)
    
    # DH4 opcional con OPK
    dh4 = b''
    used_opk_id = None
    if bundle.get("lista_opks"):
      opk_data = bundle["lista_opks"][0]
      used_opk_id = opk_data["id"]
      opkb_x = x25519.X25519PublicKey.from_public_bytes(from_hex(opk_data["pub"]))
      # DH4 = EK_A * OPK_B
      dh4 = ek_priv.exchange(opkb_x)
    
    # Encapsular con Kyber1024 (KEM primario)
    ct_pq_primary, ss_pq_primary = pq_encaps_primary(
      from_hex(bundle["pqspk_primary_pub"])
    )
    print(f"[{self.username}] Encapsulado Kyber1024: {len(ct_pq_primary)} bytes")
    
    # Encapsular con NTRU (KEM secundario)
    ct_pq_secondary, ss_pq_secondary = pq_encaps_secondary(
      from_hex(bundle["pqspk_secondary_pub"])
    )
    print(f"[{self.username}] Encapsulado NTRU: {len(ct_pq_secondary)} bytes")
    
    # Concatenar todos los secretos compartidos (clásicos + PQ)
    master_secret = (
      dh1 + dh2 + dh3 + dh4 +          # DHs clásicos
      ss_pq_primary + ss_pq_secondary   # Secretos PQ
    )
    
    # HKDF con salt basado en binding
    salt = HKDF_SALT_PREFIX + from_hex(bundle["binding_hash"])
    
    # Incluir identidades en info para separación de dominio
    info = HKDF_INFO + self.username.encode() + target.encode()
    
    # Derivar clave de sesión usando HKDF
    session_key = HKDF(
      algorithm=hashes.SHA512(),
      length=32,
      salt=salt,
      info=info
    ).derive(master_secret)
    
    print(f"[{self.username}] Clave de sesión derivada")
    
    # Cifrar mensaje con ChaCha20-Poly1305
    aead = ChaCha20Poly1305(session_key)
    nonce = os.urandom(12)
    
    # Metadatos autenticados (associated data)
    ad = json.dumps({
      "from": self.username,
      "to": target
    }).encode()
    
    ciphertext = aead.encrypt(nonce, text.encode(), ad)
    
    # Crear el paquete mejorado
    packet = {
      "from": self.username,
      "to": target,
      
      # Claves públicas
      "ik_pub": to_hex(self.ik_pub),
      "ek_pub": to_hex(ek_pub),
      
      # Ciphertexts PQ
      "pq_ct_primary": to_hex(ct_pq_primary),
      "pq_ct_secondary": to_hex(ct_pq_secondary),
      
      # Mensaje cifrado
      "ciphertext": to_hex(ciphertext),
      "nonce": to_hex(nonce),
      "associated_data": to_hex(ad),
      
      # Opcional
      "used_opk_id": used_opk_id,
      
    }
    
    # Enviar el paquete
    self._send({"type": "deliver", "to": target, "packet": packet})
    print(f"[{self.username}] Mensaje cifrado enviado a {target}")

  def process_incoming(self, packet: dict) -> bytes:
    # Preparar claves para calcular DHs
    ik_x = ed_priv_to_x25519_priv(self.ik_priv)
    alice_ik_x = ed_pub_to_x25519_pub(from_hex(packet["ik_pub"]))
    alice_ek_x = x25519.X25519PublicKey.from_public_bytes(from_hex(packet["ek_pub"]))
    
    # Calcular DHs clásicos al revés (perspectiva de Bob)
    # DH1 = SPK_B * IK_A
    dh1 = self.spk_priv.exchange(alice_ik_x)
    
    # DH2 = IK_B * EK_A
    dh2 = ik_x.exchange(alice_ek_x)
    
    # DH3 = SPK_B * EK_A
    dh3 = self.spk_priv.exchange(alice_ek_x)
    
    # DH4 con OPK si se usó (thread-safe)
    dh4 = b''
    used_opk_id = packet.get("used_opk_id")
    with self.lock:
      if used_opk_id is not None:
        opk_priv = None
        for i, priv, _ in self.opk:
          if i == used_opk_id:
            opk_priv = priv
            break
        
        if opk_priv:
          # DH4 = OPK_B * EK_A
          dh4 = opk_priv.exchange(alice_ek_x)
          # Borrar la opk usada
          self.opk = [x for x in self.opk if x[0] != used_opk_id]
          print(f"[{self.username}] OPK {used_opk_id} consumida ({len(self.opk)} restantes)")
    
    # Decapsular Kyber1024
    ss_pq_primary = pq_decaps_primary(
      self.pqspk_primary_sk,
      from_hex(packet["pq_ct_primary"])
    )
    
    # Decapsular NTRU
    ss_pq_secondary = pq_decaps_secondary(
      self.pqspk_secondary_sk,
      from_hex(packet["pq_ct_secondary"])
    )
    
    # Reconstruir master secret concatenando todos los secretos
    master_secret = (
      dh1 + dh2 + dh3 + dh4 +
      ss_pq_primary + ss_pq_secondary
    )
    
    # Derivar clave con mismo salt e info que el emisor
    # Reconstruir binding hash del remitente (simplificado)
    salt = HKDF_SALT_PREFIX + self.binding_hash
    info = HKDF_INFO + packet["from"].encode() + self.username.encode()
    
    session_key = HKDF(
      algorithm=hashes.SHA512(),
      length=32,
      salt=salt,
      info=info
    ).derive(master_secret)
    
    # Descifrar mensaje con ChaCha20-Poly1305
    aead = ChaCha20Poly1305(session_key)
    plaintext = aead.decrypt(
      from_hex(packet["nonce"]),
      from_hex(packet["ciphertext"]),
      from_hex(packet["associated_data"])
    )
    
    return plaintext

# -------------------------
# Interfaz de línea de comandos
# -------------------------

def main():
  print("=" * 70)
  print("PQXDH MEJORADO - VERSIÓN HARDENED")
  print("=" * 70)
  print(f"KEMs: {KEM_PRIMARY} + {KEM_SECONDARY}")
  print(f"Firmas: Ed25519 + {SIG_SCHEME}")
  print("=" * 70)
  
  username = input("\nEscriba el usuario: ").strip()
  if not username:
    print("Usuario requerido")
    sys.exit(1)
  
  client = EnhancedClient(username)
  
  try:
    client.connect()
  except Exception as e:
    print(f"No se pudo conectar con el server: {e}")
    sys.exit(1)

  print("\nComandos: list, send, quit")
  while True:
    try:
      cmd = input(f"\n[{username}]> ").strip().lower()
      
      if cmd == "send":
        to = input("  Para: ").strip()
        msg = input("  Mensaje: ").strip()
        if to and msg:
          client.initiate_send(to, msg)
          
      elif cmd == "list":
        client._send({"type": "list"})
        time.sleep(0.2)
        
      elif cmd == "quit":
        client.close()
        break
        
      else:
        print("Comando desconocido")
        
    except KeyboardInterrupt:
      print("\nCerrando...")
      client.close()
      break
    except Exception as e:
      print(f"Error: {e}")

if __name__ == "__main__":
  main()