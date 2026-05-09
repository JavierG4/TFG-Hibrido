

import socket
import threading
import json
import time

HOST = '127.0.0.1'
PORT = 9000

# Clase del servidor
# Este servidor tiene la función de comunicar los clientes, registrándolos y mandando bundles y mensajes entre ellos
# Este servidor no tiene protocolos de seguridad aunque no importa
# Ya que el protocolo está hecho para que no importe la seguridad del servidor

class Server:
  def __init__(self, host=HOST, port=PORT):
    self.host = host
    self.port = port
    # Creamos un socket tcp, AF_INET -> ipv4 y SOCK_STREAM -> tcp
    self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Permitir reutilizar dirección inmediatamente (evita "Address already in use")
    self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    # Creamos un diccionario que se encargue de guardar lo siguiente
    # Clave: usuario
    # Valor: (conn, addr, f); conn -> socket tcp del cliente, addr -> dirección del cliente, f -> file object
    self.clients = {}
    
    # Bundles
    # Clave: usuario
    # Valor: bundle (diccionario con claves públicas)
    self.bundles = {}
    
    # Evita condiciones de carrera
    self.lock = threading.Lock()
    
    # Flag para shutdown graceful
    self.running = True

  # Función que se encarga de arrancar el servidor
  def start(self):
    try:
      # El primer paso, asociar el socket que tenemos a la dirección y puerto
      self.sock.bind((self.host, self.port))
      # Empezamos a escuchar con un listen y permitimos 8 conexiones
      self.sock.listen(8)
      print(f"[Server] Escuchando en {self.host}:{self.port}")
      print("[Server] Esperando conexiones...")
      
      while self.running:
        try:
          # Espera conexiones de los clientes y cuando lo hace recibe el socket y su dirección
          conn, addr = self.sock.accept()
          # Creamos un thread para ese cliente
          t = threading.Thread(target=self.handle_conn, args=(conn, addr), daemon=True)
          t.start()
        except OSError as e:
          if self.running:
            print(f"[Server] Error aceptando conexión: {e}")
          break
    except Exception as e:
      print(f"[Server] Error en start(): {e}")
    finally:
      self.sock.close()
      print("[Server] Servidor cerrado")

  def handle_conn(self, conn, addr):
    """Maneja la conexión de un cliente individual"""
    # Conectamos con el cliente usando file object
    f = conn.makefile(mode='rw', encoding='utf8', newline='\n')
    username = None
    print(f"[Server] Nueva conexión desde {addr}")
    
    try:
      while self.running:
        # Leer el mensaje del cliente
        line = f.readline()
        if not line:
          # Cliente cerró conexión
          break
        
        try:
          msg = json.loads(line)
        except json.JSONDecodeError as e:
          print(f"[Server] Error JSON de {addr}: {e}")
          continue
        
        # Leemos el tipo de mensaje
        # "type": "register" | "list" | "get_bundle" | "deliver"
        msg_type = msg.get("type")
        
        # ============================================
        # REGISTER: Cliente se registra y publica bundle
        # ============================================
        if msg_type == "register":
          username = msg.get("username")
          bundle = msg.get("bundle")
          
          if not username:
            reply = {"type": "error", "msg": "Username requerido"}
            f.write(json.dumps(reply) + "\n")
            f.flush()
            continue
          
          # Registrar cliente de forma thread-safe
          with self.lock:
            # Verificar si usuario ya existe
            if username in self.clients:
              print(f"[Server] Usuario '{username}' ya conectado, reemplazando...")
            
            self.clients[username] = (conn, addr, f)
            self.bundles[username] = bundle
          
          print(f"[Server] Registrado: {username} (bundle size: {len(json.dumps(bundle))} bytes)")
          
          # ✅ CRÍTICO: Enviar confirmación inmediata
          reply = {"type": "ok", "msg": f"registered {username}"}
          f.write(json.dumps(reply) + "\n")
          f.flush()
        
        # ============================================
        # LIST: Cliente solicita lista de usuarios
        # ============================================
        elif msg_type == "list":
          with self.lock:
            users = list(self.clients.keys())
          
          # Enviar la respuesta con los usuarios
          reply = {"type": "list", "users": users}
          f.write(json.dumps(reply) + "\n")
          f.flush()
          
          if username:
            print(f"[Server] Lista enviada a {username}: {users}")
        
        # ============================================
        # GET_BUNDLE: Cliente solicita bundle de otro usuario
        # ============================================
        elif msg_type == "get_bundle":
          target_user = msg.get("to")
          
          if not target_user:
            reply = {"type": "error", "msg": "Campo 'to' requerido"}
            f.write(json.dumps(reply) + "\n")
            f.flush()
            continue
          
          bundle = None
          with self.lock:
            bundle = self.bundles.get(target_user)
          
          if bundle:
            # 🔍 DEBUG: Mostrar cuántas OPKs tiene el bundle
            opk_count = len(bundle.get("lista_opks", []))
            opk_ids = [opk.get("id") for opk in bundle.get("lista_opks", [])]
            print(f"[Server] Bundle de '{target_user}' solicitado por {username or addr}")
            print(f"[Server]    └─ OPKs disponibles: {opk_count} (IDs: {opk_ids})")
            
            # Enviar bundle encontrado
            reply = {"type": "bundle", "target": target_user, "bundle": bundle}
          else:
            # Usuario no encontrado
            reply = {"type": "error", "msg": f"Usuario '{target_user}' no tiene bundle"}
            print(f"[Server] Bundle de '{target_user}' no encontrado (solicitado por {username or addr})")
          
          f.write(json.dumps(reply) + "\n")
          f.flush()
        
        # ============================================
        # DELIVER: Cliente envía mensaje cifrado a otro cliente
        # ============================================
        elif msg_type == "deliver":
          to_user = msg.get("to")
          packet = msg.get("packet")
          
          if not to_user or not packet:
            reply = {"type": "error", "msg": "Campos 'to' y 'packet' requeridos"}
            f.write(json.dumps(reply) + "\n")
            f.flush()
            continue
          
          # ✅ NUEVO: Extraer OPK usada del packet
          used_opk_id = packet.get("used_opk_id")
          
          # Intentar entregar el mensaje
          with self.lock:
            tup = self.clients.get(to_user)
            
            if tup:
              # Usuario destino está conectado
              conn_to, addr_to, f_to = tup
              try:
                # Enviar mensaje cifrado al destinatario
                f_to.write(json.dumps({"type": "incoming", "packet": packet}) + "\n")
                f_to.flush()
                print(f"[Server] Mensaje entregado: {username or addr} → {to_user}")
                
                # ✅ NUEVO: Eliminar OPK usada del bundle
                if used_opk_id is not None and to_user in self.bundles:
                  bundle = self.bundles[to_user]
                  lista_opks = bundle.get("lista_opks", [])
                  opks_antes = len(lista_opks)
                  
                  # Filtrar para eliminar la OPK consumida
                  nueva_lista = [opk for opk in lista_opks if opk.get("id") != used_opk_id]
                  bundle["lista_opks"] = nueva_lista
                  
                  opks_despues = len(nueva_lista)
                  ids_restantes = [opk.get("id") for opk in nueva_lista]
                  
                  print(f"[Server] OPK {used_opk_id} de '{to_user}' eliminada")
                  print(f"[Server]  └─ Antes: {opks_antes} OPKs, Después: {opks_despues} OPKs")
                  print(f"[Server]  └─ IDs restantes: {ids_restantes}")
                
                # Opcional: confirmar al remitente
                # reply = {"type": "ok", "msg": "Mensaje entregado"}
                # f.write(json.dumps(reply) + "\n")
                # f.flush()
                
              except Exception as e:
                print(f"[Server] Error entregando a {to_user}: {e}")
                reply = {"type": "error", "msg": f"Error entregando a {to_user}"}
                f.write(json.dumps(reply) + "\n")
                f.flush()
            else:
              # Usuario destino no está conectado
              print(f"[Server] Usuario '{to_user}' no conectado")
              reply = {"type": "error", "msg": f"Usuario '{to_user}' no conectado"}
              f.write(json.dumps(reply) + "\n")
              f.flush()
        
        # ============================================
        # TIPO INVÁLIDO
        # ============================================
        else:
          reply = {"type": "error", "msg": f"Tipo de mensaje inválido: '{msg_type}'"}
          f.write(json.dumps(reply) + "\n")
          f.flush()
          print(f"[Server] Tipo inválido '{msg_type}' de {username or addr}")
    
    except Exception as e:
      print(f"[Server] Error manejando conexión de {addr}: {e}")
    
    finally:
      # Cleanup: remover cliente de diccionarios
      with self.lock:
        if username and username in self.clients:
          del self.clients[username]
          # Mantener bundles (públicos) por si usuario se reconecta
          # Si quieres eliminarlos, descomenta:
          # del self.bundles[username]
          print(f"[Server] Usuario '{username}' desconectado")
      
      try:
        f.close()
        conn.close()
      except:
        pass
      
      print(f"[Server] Conexión cerrada: {addr}")

  def stop(self):
    """Detiene el servidor de forma graceful"""
    print("[Server] Deteniendo servidor...")
    self.running = False
    try:
      self.sock.close()
    except:
      pass


if __name__ == "__main__":
  print("=" * 50)
  print("   SERVIDOR X3DH/PQXDH")
  print("=" * 50)
  
  srv = Server()
  
  try:
    srv.start()
  except KeyboardInterrupt:
    print("\n[Server] Interrupción detectada (Ctrl+C)")
    srv.stop()
  except Exception as e:
    print(f"[Server] Error fatal: {e}")