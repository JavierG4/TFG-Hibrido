

# Provee las claves y funciones para genera y usar claves ed25519(firmas)
# Y x25519 que sirve para DF
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

# Sirve para convertir claves a bytes y viceversa
# Hashes...
from cryptography.hazmat.primitives import serialization, hashes

# Sirve para cifrar las claves privadas al exportarlas a PEM
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption

# Algoritmo para crear la clave de sesion apartir de los dhs
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Para construir el bundle en JSON
import json

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# Para hacer la conversion de la curva
from nacl.signing import SigningKey
import nacl.bindings

import socket, threading, json, os, sys
import time

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 9000


# Se encarga de recibir bytes y devolverlo en su representacion hexadecimal en str
def to_hex(b: bytes) -> str:
  return b.hex()

# Se encarga de recibir una str en hexadecimal y pasarlo a bytes
def from_hex(s: str) -> bytes:
  return bytes.fromhex(s)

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
  ed25519_priv_64 = seed + pub

  # conversión correcta a X25519
  x_priv_bytes = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(ed25519_priv_64)
  return x25519.X25519PrivateKey.from_private_bytes(x_priv_bytes)

def ed_pub_to_x25519_pub(ed_pub_bytes: bytes) -> x25519.X25519PublicKey:
  x_pub_bytes = nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(ed_pub_bytes)
  return x25519.X25519PublicKey.from_public_bytes(x_pub_bytes)

# Funcion que se encarga de verificar si realmente es bob con quien va a comunicarse
def verificar_firma_spk(ik_pub_hex: str, spk_pub_hex: str, firma_hex: str) -> bool:
  # Lo pasamos a bytes de nuevo
  ik_pub_bytes = from_hex(ik_pub_hex)
  spk_pub_bytes = from_hex(spk_pub_hex)
  firma_bytes = from_hex(firma_hex)
  # Obtenemos ik_pub con los bytes, con la eliptica ed
  ik_pub = ed25519.Ed25519PublicKey.from_public_bytes(ik_pub_bytes)

  # Hacemos la comprobacion
  try:
    ik_pub.verify(firma_bytes, spk_pub_bytes)
    return True
  except Exception:
    return False


class Client:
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

    # Generamos la clave privada y la publica - ed25519
    self.ik_priv = ed25519.Ed25519PrivateKey.generate()
    pub = self.ik_priv.public_key()
    # Pasamos la clave a bytes para poder pasarlo por fichero o json o para calculos
    self.ik_pub_bytes = pub.public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw
    )

    # Crear un par de claves publica y privada que rota cada mes - x25519
    self.spk_priv = x25519.X25519PrivateKey.generate()
    pub = self.spk_priv.public_key()
    self.spk_pub_bytes = pub.public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw
    )

    # Crear firma spk con ik_priv y spk_pub
    self.sig = self.ik_priv.sign(self.spk_pub_bytes)

    # Bundle
    self.bundles = {}

    # Generar opks
    # Pensar en eliminar una cuando ya se usa...
    opk = []
    for i in range(10):
      # Generamos la clave publica y privada
      priv = x25519.X25519PrivateKey.generate()
      pub = priv.public_key()
      # Lo convertimos a bytes para poder trabajar con ellos
      pub = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
      )
      opk.append((i, priv, pub))
    self.opk = opk

  def connect(self):
    """Conecta al servidor y espera confirmación antes de iniciar thread"""
    # Abrimos la conexion tcp con el servidor
    self.sock = socket.create_connection((self.server_host, self.server_port))
    # Creamos un archivo para poder hacer file.write y file.readline
    self.file = self.sock.makefile(mode='rw', encoding='utf8', newline='\n')
    
    # Crear opk sin priv para mandar al bundle
    opks_sin_priv = []
    for i in range(len(self.opk)):
      opks_sin_priv.append([self.opk[i][0], self.opk[i][2]])
    
    opks_list_hex = []
    for i in range(len(opks_sin_priv)):
      x = {
        "id": i,
        "pub": to_hex(opks_sin_priv[i][1])
      }
      opks_list_hex.append(x)
    
    # Creamos un diccionario con los valores
    bundle = {
      "ik_pub": to_hex(self.ik_pub_bytes),
      "spk_pub": to_hex(self.spk_pub_bytes),
      "firma": to_hex(self.sig),
      "lista_opks": opks_list_hex
    }
    
    msg = {"type": "register", "username": self.username, "bundle": bundle}
    self._send(msg)
    
    # Esperar confirmación del servidor (bloqueo, no sleep)
    print(f"[{self.username}] Esperando confirmación del servidor...")
    line = self.file.readline()
    if line:
      response = json.loads(line)
      if response.get("type") == "ok":
        print(f"[{self.username}] ✓ Registro confirmado")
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

  # Cerrar conexion con el servidor
  def close(self):
    self.running = False
    try:
      if self.file:
        self.file.close()
      if self.sock:
        self.sock.close()
    except:
      pass

  # Funcion que se encarga de mandar información a través del socket
  def _send(self, obj: dict):
    """Envía mensaje de forma thread-safe"""
    try:
      with self.lock:
        self.file.write(json.dumps(obj) + "\n")
        self.file.flush()
    except Exception as e:
      print(f"{self.username} tuvo un error enviando al servidor: {e}")

  # Funcion que se encarga escuchar al servidor
  # incoming - Otro cliente te ha mandado un mensaje cifrado junto a sus claves
  # list - el servidor te indica los clientes
  # bundle - el bundle de otro usuario
  def _reader_thread(self):
    while self.running:
      try:
        # Comprobar si la conexión sigue activa
        line = self.file.readline()
        if not line:
          break
        msg = json.loads(line)
        typ = msg.get("type")
        
        # If de incoming
        if typ == "incoming":
          packet = msg.get("packet")
          try:
            if packet is None:
              print("\n[ERROR] Paquete recibido vacío")
              return
            pt = self.process_incoming(packet)
            print(f"\nMensaje de {packet.get('from')}: {pt.decode()}")
            print(f"[{self.username}]> ", end='', flush=True)
          except Exception as e:
            print(f"\nError descifrando mensaje: {e}")
            print(f"[{self.username}]> ", end='', flush=True)
        
        # If de list
        elif typ == "list":
          list_users = msg.get("users")
          print(f"[{self.username}] Lista de usuarios {list_users}")
        
        # If de bundle
        elif typ == "bundle":
          # Notificar con variable de condición
          with self.bundle_condition:
            self._last_bundle = msg.get("bundle")
            self.bundle_condition.notify_all()
        
        else:
          # Error
          print(f"[{self.username}] {msg}")
          
      except Exception as e:
        if self.running:
          print(f"[{self.username}] Error en reader: {e}")
        break
        
    self.running = False
    print(f"[{self.username}] Hilo lector ha finalizado.")

  # Pedir al servidor la lista de usuarios
  def _list_users(self):
    self._send({"type": "list"})

  # Solicitar un bundle al servidor con el target
  def request_bundle(self, target: str, timeout=5.0):
    """Usa variable de condición en lugar de espera activa"""
    request = {"type": "get_bundle", "to": target}
    
    # Resetear bundle anterior
    with self.bundle_condition:
      self._last_bundle = None
    
    # Enviar solicitud
    self._send(request)
    
    # Esperar respuesta con timeout (NO espera activa con sleep)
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
    # 1) Obtener el bundle FRESCO (siempre solicitar nuevo)
    bundle = self.request_bundle(target)
    if not bundle:
      print(f"[{self.username}] No hay bundle para el usuario {target}")
      return
    
    # 2) Verificar si la firma es correcta
    ik_pub_target = bundle["ik_pub"]
    spk_pub_target = bundle["spk_pub"]
    firma_target = bundle["firma"]
    lista_opks_target = bundle.get("lista_opks", [])

    if not verificar_firma_spk(ik_pub_target, spk_pub_target, firma_target):
      print(f"[{self.username}] Hubo un error comprobando la firma de {target}")
      return

    # 3) Generar ek (X25519)
    ek_priv = x25519.X25519PrivateKey.generate()
    pub = ek_priv.public_key()
    ek_pub_bytes = pub.public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw
    )
    
    # 4) Preparar las keys para el dh, es decir, usar las funciones de transformación
    # 4.1) Pasar de hex a bytes
    ik_pub_target_bytes = from_hex(ik_pub_target)
    spk_pub_target_bytes = from_hex(spk_pub_target)
    firma_target_bytes = from_hex(firma_target)

    # 4.2) Transformar valores del usuario
    ik_priv_user = ed_priv_to_x25519_priv(self.ik_priv)

    # 4.3) Transformar valores del target a x25519
    ik_pub_target_x = ed_pub_to_x25519_pub(ik_pub_target_bytes)
    spk_pub_target_x = x25519.X25519PublicKey.from_public_bytes(spk_pub_target_bytes)
    
    # Seleccionar OPK (si hay disponible)
    used_opk_id = None
    opk_pub_target = None
    if lista_opks_target:
      used_opk_id = lista_opks_target[0]["id"]
      opk_pub_target = x25519.X25519PublicKey.from_public_bytes(
        from_hex(lista_opks_target[0]["pub"])
      )
      print(f"[{self.username}] Usando OPK {used_opk_id} de {target} ({len(lista_opks_target)} disponibles)")
    else:
      print(f"[{self.username}] No hay OPKs disponibles, enviando sin DH4")

    # 5) Hacer los calculos de dh
    # DH1 = IK_A_x * SPK_B
    # DH2 = EK_A * IK_B_x
    # DH3 = EK_A * SPK_B
    # DH4 = EK_A * OPK_B (opcional)
    
    # Calcular dh1 que es IK_A * SPK_B
    dh1 = ik_priv_user.exchange(spk_pub_target_x)

    # Calcular dh2 que es EK_A * IK_B
    dh2 = ek_priv.exchange(ik_pub_target_x)

    # Calcular dh3 que es EK_A * SPK_B
    dh3 = ek_priv.exchange(spk_pub_target_x)
    
    # Calcular dh4 = EK_A * OPK_B (solo si hay OPK disponible)
    dh4 = b''
    if opk_pub_target is not None:
      dh4 = ek_priv.exchange(opk_pub_target)
    
    # Concatenar secretos compartidos
    concat_dh = dh1 + dh2 + dh3 + dh4
    
    # Derivar clave de sesión
    session_key = HKDF(
      algorithm=hashes.SHA256(),
      length=32,
      salt=None,
      info=b'X3DH session key'
    ).derive(concat_dh)

    # 6) Encriptar con chacha20-poly1305
    aead = ChaCha20Poly1305(session_key)
    nonce = os.urandom(12)
    ciphertext = aead.encrypt(nonce, text.encode(), associated_data=None)

    # 7) Crear el paquete
    packet = {
      "from": self.username,
      "to": target,
      "ik_pub": to_hex(self.ik_pub_bytes),
      "ek_pub": to_hex(ek_pub_bytes),
      "ciphertext": to_hex(ciphertext),
      "nonce": to_hex(nonce),
      "used_opk_id": used_opk_id
    }

    # 8) Enviar el paquete
    self._send({"type": "deliver", "to": target, "packet": packet})
    print(f"[{self.username}] ✓ Se ha enviado el bundle con el mensaje cifrado a {target}")

  def process_incoming(self, bundle: dict) -> bytes:
    # 1) Recibir paquete y separar las partes de este
    ik_pub_target = from_hex(bundle["ik_pub"])
    ek_pub_target = from_hex(bundle["ek_pub"])
    ciphertext = from_hex(bundle["ciphertext"])
    nonce = from_hex(bundle["nonce"])
    
    # 2) Hacer conversiones para poder calcular dh
    # Convertir ik_pub de target en x25519 para hacer el calculo
    ik_pub_x_target = ed_pub_to_x25519_pub(ik_pub_target)

    # Convertir nuestras claves
    ik_x_priv = ed_priv_to_x25519_priv(self.ik_priv)
    spk_priv = self.spk_priv
    
    # Seleccionamos la opk correcta (thread-safe)
    opk_priv = None
    used_opk_id = bundle.get("used_opk_id")
    
    # Acceso thread-safe a self.opk
    with self.lock:
      if used_opk_id is not None:
        for i, priv, _ in self.opk:
          if i == used_opk_id:
            opk_priv = priv
            break
        
        # Verificar si OPK fue encontrada
        if opk_priv is None:
          raise ValueError(f"OPK {used_opk_id} no encontrada (ya fue consumida)")
    
    ek_pub_target_x = x25519.X25519PublicKey.from_public_bytes(ek_pub_target)

    # 3) Calcular los dhs al reves
    # DH1 = IK_A_x * SPK_B
    # DH2 = EK_A * IK_B_x
    # DH3 = EK_A * SPK_B
    # DH4 = EK_A * OPK_B (opcional)
    
    # Calcular dh1 que es SPK_B * IK_A (desde perspectiva de Bob)
    dh1 = spk_priv.exchange(ik_pub_x_target)

    # Calcular dh2 que es IK_B * EK_A
    dh2 = ik_x_priv.exchange(ek_pub_target_x)

    # Calcular dh3 que es SPK_B * EK_A
    dh3 = spk_priv.exchange(ek_pub_target_x)
    
    # Calcular dh4 = OPK_B * EK_A (solo si se usó OPK)
    dh4 = b''
    if opk_priv is not None:
      dh4 = opk_priv.exchange(ek_pub_target_x)

    # Concatenar secretos
    concat_dh = dh1 + dh2 + dh3 + dh4
    
    # Derivar clave de sesión
    session_key = HKDF(
      algorithm=hashes.SHA256(),
      length=32,
      salt=None,
      info=b'X3DH session key'
    ).derive(concat_dh)

    # Borrar la opk usada de forma thread-safe
    with self.lock:
      self.opk = [x for x in self.opk if x[0] != used_opk_id]
      if used_opk_id is not None:
        print(f"[{self.username}] OPK {used_opk_id} consumida ({len(self.opk)} restantes)")

    # 4) Usar chacha20-poly1305 para descifrarlo
    aead = ChaCha20Poly1305(session_key)
    pt = aead.decrypt(nonce, ciphertext, associated_data=None)
    return pt


# -------------------------
# Interfaz de línea de comandos
# -------------------------
def main():
  print("=== X3DH Chat Cliente/Servidor (Versión Corregida) ===")
  username = input("Escriba el usuario: ").strip()
  if not username:
    print("Usuario requerido")
    sys.exit(1)
  
  client = Client(username)
  try:
    client.connect()
  except Exception as e:
    print(f"No se pudo conectar con el server: {e}")
    sys.exit(1)

  print("\nComandos: list, send, check, quit")
  while True:
    cmd = input(f"[{username}]> ").strip().lower()
    if cmd == "list":
      client._list_users()
      # La respuesta se imprime en el hilo de lectura
      time.sleep(0.2)
    elif cmd == "send":
      to = input("  Para: ").strip()
      txt = input("  Mensaje: ").strip()
      if to and txt:
        client.initiate_send(to, txt)
    elif cmd == "check":
      # Los mensajes entrantes se manejan automáticamente en el hilo de lectura
      print("Comprobando buzón...")
      time.sleep(0.2)
    elif cmd == "quit":
      sys.exit(0)
      client.close()
      break
    else:
      print("Comando desconocido.")

if __name__ == "__main__":
  main()