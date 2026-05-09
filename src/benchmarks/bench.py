#!/usr/bin/env python3
# ==========================================
# Benchmark de Tamanos de Mensaje y Overhead de Red
# Calcula overhead en bundles, mensajes iniciales, y ancho de banda
# Exporta resultados a CSV para analisis
# ==========================================

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives import serialization

import nacl.bindings
import oqs
import csv
from datetime import datetime

# -------------------------
# Funciones de conversion
# -------------------------

def ed_priv_to_x25519_priv(ed_priv):
  seed = ed_priv.private_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PrivateFormat.Raw,
    encryption_algorithm=serialization.NoEncryption()
  )
  pub = ed_priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
  )
  ed_priv_64 = seed + pub
  x_priv = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(ed_priv_64)
  return x25519.X25519PrivateKey.from_private_bytes(x_priv)

# -------------------------
# Funciones KEM
# -------------------------

def kem_keygen(kem_name):
  with oqs.KeyEncapsulation(kem_name) as kem:
    pk = kem.generate_keypair()
    sk = kem.export_secret_key()
  return sk, pk

def kem_sizes(kem_name):
  with oqs.KeyEncapsulation(kem_name) as kem:
    pk = kem.generate_keypair()
    sk = kem.export_secret_key()
    ct, ss = kem.encap_secret(pk)
    
    return {
      "pk": len(pk),
      "sk": len(sk),
      "ct": len(ct),
      "ss": len(ss)
    }

def sig_sizes(sig_name):
  with oqs.Signature(sig_name) as sig:
    pk = sig.generate_keypair()
    sk = sig.export_secret_key()
    msg = b"test"
    signature = sig.sign(msg)
    
    return {
      "pk": len(pk),
      "sk": len(sk),
      "sig": len(signature)
    }

# -------------------------
# Calculo de tamanos X3DH
# -------------------------

def calculate_x3dh_sizes():
  # Claves clasicas
  ik_size = 32  # Ed25519 public key
  spk_size = 32  # X25519 public key
  spk_sig_size = 64  # Ed25519 signature
  opk_size = 32  # X25519 public key
  ek_size = 32  # X25519 ephemeral key
  
  # Bundle
  bundle_size = (
    ik_size +       # IK pub
    spk_size +      # SPK pub
    spk_sig_size +  # SPK signature
    (opk_size * 10) # 10 OPKs
  )
  
  # Mensaje inicial
  msg_size = (
    ik_size +  # IK pub sender
    ek_size +  # EK pub
    1 +        # OPK ID
    50 +       # Ciphertext (estimado para mensaje corto)
    16         # Auth tag
  )
  
  return {
    "protocol": "X3DH",
    "bundle_size": bundle_size,
    "msg_size": msg_size,
    "total_handshake": bundle_size + msg_size
  }

# -------------------------
# Calculo de tamanos PQXDH
# -------------------------

def calculate_pqxdh_sizes(kem_name):
  kem_data = kem_sizes(kem_name)
  
  # Claves clasicas (igual que X3DH)
  ik_size = 32
  spk_size = 32
  spk_sig_size = 64
  opk_size = 32
  ek_size = 32
  
  # Bundle (X3DH + PQSPK)
  bundle_size = (
    ik_size +           # IK pub
    spk_size +          # SPK pub
    spk_sig_size +      # SPK signature
    (opk_size * 10) +   # 10 OPKs
    kem_data["pk"] +    # PQSPK pub
    64                  # PQSPK signature (Ed25519)
  )
  
  # Mensaje inicial (X3DH + ct_pq)
  msg_size = (
    ik_size +        # IK pub sender
    ek_size +        # EK pub
    1 +              # OPK ID
    kem_data["ct"] + # PQ ciphertext
    50 +             # Ciphertext (estimado)
    16               # Auth tag
  )
  
  return {
    "protocol": f"PQXDH-{kem_name}",
    "bundle_size": bundle_size,
    "msg_size": msg_size,
    "total_handshake": bundle_size + msg_size
  }

# -------------------------
# Calculo de tamanos Mejorado
# -------------------------

def calculate_enhanced_sizes():
  kyber_data = kem_sizes("Kyber1024")
  ntru_data = kem_sizes("NTRU-HPS-4096-1229")
  dilithium_data = sig_sizes("ML-DSA-87")
  
  # Claves clasicas
  ik_size = 32
  spk_size = 32
  spk_sig_size = 64
  opk_size = 32
  ek_size = 32
  
  # Bundle (X3DH + Kyber + NTRU + ML-DSA-87+ TTL + Binding)
  bundle_size = (
    # Claves clasicas
    ik_size +                 # IK pub (Ed25519)
    spk_size +                # SPK pub
    spk_sig_size +            # SPK signature
    (opk_size * 10) +         # 10 OPKs
    
    # Claves post-cuanticas (Mejoras 1, 2, 3)
    kyber_data["pk"] +        # PQSPK primary (Kyber1024) - Mejora 2
    ntru_data["pk"] +         # PQSPK secondary (NTRU) - Mejora 3
    dilithium_data["pk"] +    # PQIK pub (ML-DSA-87) - Mejora 1
    
    # Binding criptografico reforzado (Mejora 5)
    64 +                      # binding_hash (SHA512)
    64 +                      # binding_sig_ed25519
    dilithium_data["sig"] +   # binding_sig_dilithium
    
    # Time-To-Live (Mejora 4)
    8 +                       # timestamp (Unix timestamp)
    4                         # ttl (segundos)
  )
  
  # Mensaje inicial
  msg_size = (
    # Claves efimeras
    ik_size +          # IK pub sender (32 B)
    ek_size +          # EK pub (32 B)
    
    # PQ ciphertexts (Mejoras 2, 3)
    kyber_data["ct"] + # PQ ciphertext primary (Kyber1024)
    ntru_data["ct"] +  # PQ ciphertext secondary (NTRU)
    
    # Mensaje cifrado
    50 +               # Ciphertext (estimado para mensaje corto)
    16 +               # Auth tag (ChaCha20Poly1305)
    12 +               # Nonce
    
    # Metadatos
    1 +                # OPK ID
    20 +               # from username (estimado)
    20 +               # to username (estimado)
    50 +               # associated_data JSON (pequeño)
    80                 # capabilities_used JSON
  )
  
  return {
    "protocol": "Mejorado",
    "bundle_size": bundle_size,
    "msg_size": msg_size,
    "total_handshake": bundle_size + msg_size
  }

# -------------------------
# Calculo de overhead de red
# -------------------------

def calculate_network_overhead():
  latencias_red = {
    "5G": 10,    # ms
    "4G": 50,    # ms
    "3G": 100,   # ms
    "2G": 300    # ms
  }
  
  anchos_banda = {
    "5G": 100,   # Mbps
    "4G": 10,    # Mbps
    "3G": 1,     # Mbps
    "2G": 0.1    # Mbps
  }
  
  # Convertir Mbps a bytes/ms
  # 1 Mbps = 1,000,000 bits/s = 125,000 bytes/s = 125 bytes/ms
  bytes_per_ms = {k: v * 125 for k, v in anchos_banda.items()}
  
  protocolos = {
    "X3DH": calculate_x3dh_sizes(),
    "PQXDH-Kyber512": calculate_pqxdh_sizes("Kyber512"),
    "PQXDH-Kyber768": calculate_pqxdh_sizes("Kyber768"),
    "PQXDH-Kyber1024": calculate_pqxdh_sizes("Kyber1024"),
    "Mejorado": calculate_enhanced_sizes()
  }
  
  results = []
  
  for proto_name, proto_data in protocolos.items():
    total_bytes = proto_data["total_handshake"]
    
    for red, latencia in latencias_red.items():
      ancho = bytes_per_ms[red]
      
      # Tiempo de transmision = bytes / (bytes/ms)
      tiempo_transmision = total_bytes / ancho
      
      # Overhead total = latencia RTT + tiempo transmision
      # RTT = 2 * latencia (ida y vuelta)
      overhead_total = (2 * latencia) + tiempo_transmision
      
      results.append({
        "protocolo": proto_name,
        "red": red,
        "tamano_bytes": total_bytes,
        "latencia_ms": latencia,
        "tiempo_transmision_ms": tiempo_transmision,
        "overhead_total_ms": overhead_total
      })
  
  return results

# -------------------------
# Exportacion CSV
# -------------------------

def export_sizes(filename="benchmark_message_sizes.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow([
      "Protocolo",
      "Bundle_bytes", "Mensaje_inicial_bytes", "Total_handshake_bytes",
      "Overhead_vs_X3DH_bytes", "Overhead_vs_X3DH_percent"
    ])
    
    x3dh = calculate_x3dh_sizes()
    kyber512 = calculate_pqxdh_sizes("Kyber512")
    kyber768 = calculate_pqxdh_sizes("Kyber768")
    kyber1024 = calculate_pqxdh_sizes("Kyber1024")
    mejorado = calculate_enhanced_sizes()
    
    x3dh_total = x3dh["total_handshake"]
    
    for proto in [x3dh, kyber512, kyber768, kyber1024, mejorado]:
      overhead = proto["total_handshake"] - x3dh_total
      overhead_pct = (overhead / x3dh_total) * 100 if x3dh_total > 0 else 0
      
      writer.writerow([
        proto["protocol"],
        proto["bundle_size"],
        proto["msg_size"],
        proto["total_handshake"],
        overhead,
        f"{overhead_pct:.2f}"
      ])
  
  print(f"Tamanos exportados: {filename}")

def export_network_overhead(results, filename="benchmark_network_overhead.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow([
      "Protocolo", "Red",
      "Tamano_bytes", "Latencia_ms", "Transmision_ms", "Overhead_total_ms"
    ])
    
    for r in results:
      writer.writerow([
        r["protocolo"],
        r["red"],
        r["tamano_bytes"],
        f"{r['latencia_ms']:.2f}",
        f"{r['tiempo_transmision_ms']:.2f}",
        f"{r['overhead_total_ms']:.2f}"
      ])
  
  print(f"Overhead de red exportado: {filename}")

def export_bundle_breakdown(filename="benchmark_bundle_breakdown.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow([
      "Protocolo",
      "IK_bytes", "SPK_bytes", "SPK_sig_bytes", "OPKs_bytes",
      "PQSPK_primary_bytes", "PQSPK_secondary_bytes",
      "PQIK_bytes", "Binding_bytes", "TTL_metadata_bytes",
      "Total_bundle_bytes"
    ])
    
    # X3DH
    writer.writerow([
      "X3DH",
      32, 32, 64, 320,  # IK, SPK, SPK_sig, 10 OPKs
      0, 0,             # No PQSPK
      0,                # No PQIK
      0,                # No binding reforzado
      0,                # No TTL metadata
      448
    ])
    
    # PQXDH variants
    for kem_name in ["Kyber512", "Kyber768", "Kyber1024"]:
      kem_data = kem_sizes(kem_name)
      total = 32 + 32 + 64 + 320 + kem_data["pk"] + 64
      writer.writerow([
        f"PQXDH-{kem_name}",
        32, 32, 64, 320,
        kem_data["pk"], 0,  # Solo primary KEM, no secondary
        0,                  # No PQIK
        64,                 # Solo firma Ed25519 de PQSPK
        0,                  # No TTL metadata
        total
      ])
    
    # Mejorado (5 mejoras)
    kyber_data = kem_sizes("Kyber1024")
    ntru_data = kem_sizes("NTRU-HPS-4096-1229")
    dilithium_data = sig_sizes("ML-DSA-87")
    
    # Binding: hash(64) + sig_ed25519(64) + sig_dilithium
    binding_total = 64 + 64 + dilithium_data["sig"]
    
    # TTL metadata: timestamp(8) + ttl(4)
    ttl_metadata = 8 + 4
    
    total_mejorado = (
      32 + 32 + 64 + 320 +              # Clasicas
      kyber_data["pk"] + ntru_data["pk"] +  # KEMs (Mejoras 2, 3)
      dilithium_data["pk"] +            # PQIK (Mejora 1)
      binding_total +                   # Binding reforzado (Mejora 5)
      ttl_metadata                      # TTL (Mejora 4)
    )
    
    writer.writerow([
      "Mejorado",
      32, 32, 64, 320,
      kyber_data["pk"], ntru_data["pk"],
      dilithium_data["pk"],
      binding_total,
      ttl_metadata,
      total_mejorado
    ])
  
  print(f"Desglose de bundles exportado: {filename}")

def export_all_kems_sizes(filename="benchmark_all_kems_sizes.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow([
      "Algoritmo", "PK_bytes", "SK_bytes", "CT_bytes", "SS_bytes",
      "Total_handshake_bytes"
    ])
    
    all_kems = [
      "Kyber512",
      "Kyber768",
      "Kyber1024",
      "NTRU-HPS-2048-509",
      "NTRU-HPS-4096-1229",
      "Classic-McEliece-348864",
      "Classic-McEliece-460896",
      "FrodoKEM-640-AES",
      "FrodoKEM-976-AES"
    ]
    
    for kem_name in all_kems:
      try:
        data = kem_sizes(kem_name)
        # Bundle overhead = PK + signature
        # Message overhead = CT
        total_handshake = data["pk"] + 64 + data["ct"]  # PK + Ed25519 sig + CT
        
        writer.writerow([
          kem_name,
          data["pk"],
          data["sk"],
          data["ct"],
          data["ss"],
          total_handshake
        ])
      except Exception as e:
        print(f"  Advertencia: {kem_name} no disponible en liboqs instalado")
        writer.writerow([
          kem_name,
          "N/A", "N/A", "N/A", "N/A", "N/A"
        ])
  
  print(f"Tamanos de todos los KEMs exportado: {filename}")

# -------------------------
# Main
# -------------------------

def main():
  print("=" * 80)
  print("BENCHMARK DE TAMANOS Y OVERHEAD DE RED")
  print("=" * 80)
  print(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
  
  # Calcular tamanos
  print(f"\n{'='*80}")
  print("CALCULANDO TAMANOS")
  print(f"{'='*80}\n")
  
  x3dh = calculate_x3dh_sizes()
  kyber512 = calculate_pqxdh_sizes("Kyber512")
  kyber768 = calculate_pqxdh_sizes("Kyber768")
  kyber1024 = calculate_pqxdh_sizes("Kyber1024")
  mejorado = calculate_enhanced_sizes()
  
  protocolos = [x3dh, kyber512, kyber768, kyber1024, mejorado]
  
  print(f"{'Protocolo':<20} {'Bundle':>10} {'Mensaje':>10} {'Total':>10}")
  print("-" * 60)
  for p in protocolos:
    print(f"{p['protocol']:<20} {p['bundle_size']:>10} {p['msg_size']:>10} {p['total_handshake']:>10}")
  
  # Calcular overhead de red
  print(f"\n{'='*80}")
  print("CALCULANDO OVERHEAD DE RED")
  print(f"{'='*80}\n")
  
  network_results = calculate_network_overhead()
  
  # Exportar resultados
  print(f"\n{'='*80}")
  print("EXPORTANDO RESULTADOS")
  print(f"{'='*80}\n")
  
  export_sizes()
  export_network_overhead(network_results)
  export_bundle_breakdown()
  export_all_kems_sizes()
  
  print(f"\n{'='*80}")
  print("COMPLETADO")
  print(f"{'='*80}")
  print("\nArchivos generados:")
  print("  - benchmark_message_sizes.csv")
  print("  - benchmark_network_overhead.csv")
  print("  - benchmark_bundle_breakdown.csv")
  print("  - benchmark_all_kems_sizes.csv")

if __name__ == "__main__":
  main()