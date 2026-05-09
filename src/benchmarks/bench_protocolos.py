#!/usr/bin/env python3
# ==========================================
# Benchmark Completo de Protocolos
# Compara X3DH, PQXDH (todas variantes Kyber), y Protocolo Mejorado
# Exporta resultados a CSV para analisis en Excel
# ==========================================

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import nacl.bindings
import oqs
import time
import statistics
import os
import csv
from datetime import datetime

# Configuracion
ITERATIONS = 1000
HKDF_INFO = b"Session key"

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

def ed_pub_to_x25519_pub(ed_pub_bytes: bytes):
  x_pub = nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(ed_pub_bytes)
  return x25519.X25519PublicKey.from_public_bytes(x_pub)

# -------------------------
# Funciones KEM
# -------------------------

def kem_keygen(kem_name):
  with oqs.KeyEncapsulation(kem_name) as kem:
    pk = kem.generate_keypair()
    sk = kem.export_secret_key()
  return sk, pk

def kem_encaps(kem_name, pk):
  with oqs.KeyEncapsulation(kem_name) as kem:
    return kem.encap_secret(pk)

def kem_decaps(kem_name, sk, ct):
  with oqs.KeyEncapsulation(kem_name, sk) as kem:
    return kem.decap_secret(ct)

# -------------------------
# Funciones Firma PQ
# -------------------------

def sig_keygen(sig_name):
  with oqs.Signature(sig_name) as sig:
    pk = sig.generate_keypair()
    sk = sig.export_secret_key()
  return sk, pk

def sig_sign(sig_name, sk, msg):
  with oqs.Signature(sig_name, sk) as sig:
    return sig.sign(msg)

# -------------------------
# Clase Usuario
# -------------------------

class User:
  def __init__(self, name, kem_name=None, sig_name=None, use_secondary_kem=False):
    self.name = name
    
    # Claves clasicas
    self.ik_priv = ed25519.Ed25519PrivateKey.generate()
    self.ik_pub = self.ik_priv.public_key().public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw
    )
    
    self.spk_priv = x25519.X25519PrivateKey.generate()
    self.spk_pub = self.spk_priv.public_key().public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw
    )
    self.spk_sig = self.ik_priv.sign(self.spk_pub)
    
    # Claves post-cuanticas
    self.pqspk_sk = None
    self.pqspk_pk = None
    self.pqspk_sig = None
    
    if kem_name:
      self.pqspk_sk, self.pqspk_pk = kem_keygen(kem_name)
      self.pqspk_sig = self.ik_priv.sign(self.pqspk_pk)
    
    # KEM secundario
    self.pqspk_secondary_sk = None
    self.pqspk_secondary_pk = None
    
    if use_secondary_kem:
      self.pqspk_secondary_sk, self.pqspk_secondary_pk = kem_keygen("NTRU-HPS-4096-1229")
    
    # Firma PQ
    self.pqik_priv = None
    self.pqik_pub = None
    
    if sig_name:
      self.pqik_priv, self.pqik_pub = sig_keygen(sig_name)

# -------------------------
# Benchmark X3DH
# -------------------------

def measure_x3dh():
  alice = User("Alice")
  bob = User("Bob")
  plaintext = b"Test message"
  
  start_total = time.perf_counter()
  
  # Alice
  start_alice = time.perf_counter()
  
  ek_priv = x25519.X25519PrivateKey.generate()
  ek_pub = ek_priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
  )
  
  ik_x = ed_priv_to_x25519_priv(alice.ik_priv)
  ikb_x = ed_pub_to_x25519_pub(bob.ik_pub)
  spkb_x = x25519.X25519PublicKey.from_public_bytes(bob.spk_pub)
  
  dh1 = ik_x.exchange(spkb_x)
  dh2 = ek_priv.exchange(ikb_x)
  dh3 = ek_priv.exchange(spkb_x)
  
  master = dh1 + dh2 + dh3
  sk_alice = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=HKDF_INFO
  ).derive(master)
  
  aead = ChaCha20Poly1305(sk_alice)
  nonce = os.urandom(12)
  ciphertext = aead.encrypt(nonce, plaintext, None)
  
  end_alice = time.perf_counter()
  alice_time = (end_alice - start_alice) * 1000
  
  # Bob
  start_bob = time.perf_counter()
  
  ik_x_bob = ed_priv_to_x25519_priv(bob.ik_priv)
  alice_ik_x = ed_pub_to_x25519_pub(alice.ik_pub)
  alice_ek_x = x25519.X25519PublicKey.from_public_bytes(ek_pub)
  
  dh1_bob = bob.spk_priv.exchange(alice_ik_x)
  dh2_bob = ik_x_bob.exchange(alice_ek_x)
  dh3_bob = bob.spk_priv.exchange(alice_ek_x)
  
  master_bob = dh1_bob + dh2_bob + dh3_bob
  sk_bob = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=HKDF_INFO
  ).derive(master_bob)
  
  aead_bob = ChaCha20Poly1305(sk_bob)
  plaintext_recovered = aead_bob.decrypt(nonce, ciphertext, None)
  
  end_bob = time.perf_counter()
  bob_time = (end_bob - start_bob) * 1000
  
  end_total = time.perf_counter()
  total_time = (end_total - start_total) * 1000
  
  assert plaintext == plaintext_recovered
  assert sk_alice == sk_bob
  
  return {
    "alice_time": alice_time,
    "bob_time": bob_time,
    "total_time": total_time
  }

# -------------------------
# Benchmark PQXDH
# -------------------------

def measure_pqxdh(kem_name):
  alice = User("Alice", kem_name=kem_name)
  bob = User("Bob", kem_name=kem_name)
  plaintext = b"Test message"
  
  start_total = time.perf_counter()
  
  # Alice
  start_alice = time.perf_counter()
  
  ek_priv = x25519.X25519PrivateKey.generate()
  ek_pub = ek_priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
  )
  
  ik_x = ed_priv_to_x25519_priv(alice.ik_priv)
  ikb_x = ed_pub_to_x25519_pub(bob.ik_pub)
  spkb_x = x25519.X25519PublicKey.from_public_bytes(bob.spk_pub)
  
  dh1 = ik_x.exchange(spkb_x)
  dh2 = ek_priv.exchange(ikb_x)
  dh3 = ek_priv.exchange(spkb_x)
  
  ct_pq, ss_pq = kem_encaps(kem_name, bob.pqspk_pk)
  
  master = dh1 + dh2 + dh3 + ss_pq
  sk_alice = HKDF(
    algorithm=hashes.SHA512(),
    length=32,
    salt=None,
    info=HKDF_INFO
  ).derive(master)
  
  aead = ChaCha20Poly1305(sk_alice)
  nonce = os.urandom(12)
  ciphertext = aead.encrypt(nonce, plaintext, None)
  
  end_alice = time.perf_counter()
  alice_time = (end_alice - start_alice) * 1000
  
  # Bob
  start_bob = time.perf_counter()
  
  ik_x_bob = ed_priv_to_x25519_priv(bob.ik_priv)
  alice_ik_x = ed_pub_to_x25519_pub(alice.ik_pub)
  alice_ek_x = x25519.X25519PublicKey.from_public_bytes(ek_pub)
  
  dh1_bob = bob.spk_priv.exchange(alice_ik_x)
  dh2_bob = ik_x_bob.exchange(alice_ek_x)
  dh3_bob = bob.spk_priv.exchange(alice_ek_x)
  
  ss_pq_bob = kem_decaps(kem_name, bob.pqspk_sk, ct_pq)
  
  master_bob = dh1_bob + dh2_bob + dh3_bob + ss_pq_bob
  sk_bob = HKDF(
    algorithm=hashes.SHA512(),
    length=32,
    salt=None,
    info=HKDF_INFO
  ).derive(master_bob)
  
  aead_bob = ChaCha20Poly1305(sk_bob)
  plaintext_recovered = aead_bob.decrypt(nonce, ciphertext, None)
  
  end_bob = time.perf_counter()
  bob_time = (end_bob - start_bob) * 1000
  
  end_total = time.perf_counter()
  total_time = (end_total - start_total) * 1000
  
  assert plaintext == plaintext_recovered
  assert sk_alice == sk_bob
  
  return {
    "alice_time": alice_time,
    "bob_time": bob_time,
    "total_time": total_time
  }

# -------------------------
# Benchmark Protocolo Mejorado
# -------------------------

def measure_enhanced():
  alice = User("Alice", kem_name="Kyber1024", sig_name="ML-DSA-87", use_secondary_kem=True)
  bob = User("Bob", kem_name="Kyber1024", sig_name="ML-DSA-87", use_secondary_kem=True)
  plaintext = b"Test message"
  
  start_total = time.perf_counter()
  
  # Alice
  start_alice = time.perf_counter()
  
  ek_priv = x25519.X25519PrivateKey.generate()
  ek_pub = ek_priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
  )
  
  ik_x = ed_priv_to_x25519_priv(alice.ik_priv)
  ikb_x = ed_pub_to_x25519_pub(bob.ik_pub)
  spkb_x = x25519.X25519PublicKey.from_public_bytes(bob.spk_pub)
  
  dh1 = ik_x.exchange(spkb_x)
  dh2 = ek_priv.exchange(ikb_x)
  dh3 = ek_priv.exchange(spkb_x)
  
  ct_pq_primary, ss_pq_primary = kem_encaps("Kyber1024", bob.pqspk_pk)
  ct_pq_secondary, ss_pq_secondary = kem_encaps("NTRU-HPS-4096-1229", bob.pqspk_secondary_pk)
  
  master = dh1 + dh2 + dh3 + ss_pq_primary + ss_pq_secondary
  sk_alice = HKDF(
    algorithm=hashes.SHA512(),
    length=32,
    salt=None,
    info=HKDF_INFO
  ).derive(master)
  
  aead = ChaCha20Poly1305(sk_alice)
  nonce = os.urandom(12)
  ciphertext = aead.encrypt(nonce, plaintext, None)
  
  end_alice = time.perf_counter()
  alice_time = (end_alice - start_alice) * 1000
  
  # Bob
  start_bob = time.perf_counter()
  
  ik_x_bob = ed_priv_to_x25519_priv(bob.ik_priv)
  alice_ik_x = ed_pub_to_x25519_pub(alice.ik_pub)
  alice_ek_x = x25519.X25519PublicKey.from_public_bytes(ek_pub)
  
  dh1_bob = bob.spk_priv.exchange(alice_ik_x)
  dh2_bob = ik_x_bob.exchange(alice_ek_x)
  dh3_bob = bob.spk_priv.exchange(alice_ek_x)
  
  ss_pq_primary_bob = kem_decaps("Kyber1024", bob.pqspk_sk, ct_pq_primary)
  ss_pq_secondary_bob = kem_decaps("NTRU-HPS-4096-1229", bob.pqspk_secondary_sk, ct_pq_secondary)
  
  master_bob = dh1_bob + dh2_bob + dh3_bob + ss_pq_primary_bob + ss_pq_secondary_bob
  sk_bob = HKDF(
    algorithm=hashes.SHA512(),
    length=32,
    salt=None,
    info=HKDF_INFO
  ).derive(master_bob)
  
  aead_bob = ChaCha20Poly1305(sk_bob)
  plaintext_recovered = aead_bob.decrypt(nonce, ciphertext, None)
  
  end_bob = time.perf_counter()
  bob_time = (end_bob - start_bob) * 1000
  
  end_total = time.perf_counter()
  total_time = (end_total - start_total) * 1000
  
  assert plaintext == plaintext_recovered
  assert sk_alice == sk_bob
  
  return {
    "alice_time": alice_time,
    "bob_time": bob_time,
    "total_time": total_time
  }

# -------------------------
# Analisis estadistico
# -------------------------

def compute_stats(values):
  return {
    "mean": statistics.mean(values),
    "median": statistics.median(values),
    "stdev": statistics.stdev(values) if len(values) > 1 else 0,
    "min": min(values),
    "max": max(values),
    "p95": sorted(values)[int(len(values) * 0.95)],
    "p99": sorted(values)[int(len(values) * 0.99)]
  }

# -------------------------
# Exportacion CSV
# -------------------------

def export_raw_data(results, filename="benchmark_protocols_raw.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    header = ["Iteracion"]
    for variant in results.keys():
      header.extend([f"{variant}_Alice_ms", f"{variant}_Bob_ms", f"{variant}_Total_ms"])
    writer.writerow(header)
    
    for i in range(ITERATIONS):
      row = [i + 1]
      for variant in results.keys():
        measurements = results[variant]
        row.extend([
          f"{measurements[i]['alice_time']:.6f}",
          f"{measurements[i]['bob_time']:.6f}",
          f"{measurements[i]['total_time']:.6f}"
        ])
      writer.writerow(row)
  
  print(f"Datos crudos exportados: {filename}")

def export_statistics(stats, filename="benchmark_protocols_stats.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow(["Protocolo", "Operacion", "Media_ms", "Mediana_ms", "StdDev_ms",
                     "Min_ms", "Max_ms", "P95_ms", "P99_ms"])
    
    for variant, variant_stats in stats.items():
      for operation in ["alice", "bob", "total"]:
        s = variant_stats[operation]
        writer.writerow([
          variant,
          operation.capitalize(),
          f"{s['mean']:.6f}",
          f"{s['median']:.6f}",
          f"{s['stdev']:.6f}",
          f"{s['min']:.6f}",
          f"{s['max']:.6f}",
          f"{s['p95']:.6f}",
          f"{s['p99']:.6f}"
        ])
  
  print(f"Estadisticas exportadas: {filename}")

def export_comparison(stats, filename="benchmark_protocols_comparison.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow(["Protocolo", "Alice_Media_ms", "Bob_Media_ms", "Total_Media_ms",
                     "Overhead_vs_X3DH_ms", "Overhead_vs_X3DH_percent"])
    
    x3dh_total = stats["X3DH"]["total"]["mean"]
    
    for variant, variant_stats in stats.items():
      alice_mean = variant_stats["alice"]["mean"]
      bob_mean = variant_stats["bob"]["mean"]
      total_mean = variant_stats["total"]["mean"]
      
      overhead = total_mean - x3dh_total
      overhead_pct = (overhead / x3dh_total) * 100 if x3dh_total > 0 else 0
      
      writer.writerow([
        variant,
        f"{alice_mean:.6f}",
        f"{bob_mean:.6f}",
        f"{total_mean:.6f}",
        f"{overhead:.6f}",
        f"{overhead_pct:.2f}"
      ])
  
  print(f"Comparacion exportada: {filename}")

# -------------------------
# Main
# -------------------------

def main():
  print("=" * 80)
  print("BENCHMARK COMPLETO DE PROTOCOLOS")
  print("=" * 80)
  print(f"Iteraciones: {ITERATIONS}")
  print(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
  print("\nVariantes:")
  print("  1. X3DH")
  print("  2. PQXDH-Kyber512")
  print("  3. PQXDH-Kyber768")
  print("  4. PQXDH-Kyber1024")
  print("  5. Mejorado (Kyber1024 + NTRU + Dilithium3)")
  
  variants = {
    "X3DH": lambda: measure_x3dh(),
    "PQXDH-Kyber512": lambda: measure_pqxdh("Kyber512"),
    "PQXDH-Kyber768": lambda: measure_pqxdh("Kyber768"),
    "PQXDH-Kyber1024": lambda: measure_pqxdh("Kyber1024"),
    "Mejorado": lambda: measure_enhanced()
  }
  
  results = {}
  stats = {}
  
  for variant_name, measure_func in variants.items():
    print(f"\n{'='*80}")
    print(f"Ejecutando: {variant_name}")
    print(f"{'='*80}")
    
    measurements = []
    for i in range(ITERATIONS):
      if (i + 1) % 100 == 0:
        print(f"Progreso: {i + 1}/{ITERATIONS}")
      measurements.append(measure_func())
    
    results[variant_name] = measurements
    
    stats[variant_name] = {
      "alice": compute_stats([m["alice_time"] for m in measurements]),
      "bob": compute_stats([m["bob_time"] for m in measurements]),
      "total": compute_stats([m["total_time"] for m in measurements])
    }
    
    print(f"Completado: {variant_name}")
    print(f"  Alice: {stats[variant_name]['alice']['mean']:.3f} ms")
    print(f"  Bob: {stats[variant_name]['bob']['mean']:.3f} ms")
    print(f"  Total: {stats[variant_name]['total']['mean']:.3f} ms")
  
  print(f"\n{'='*80}")
  print("EXPORTANDO RESULTADOS")
  print(f"{'='*80}\n")
  
  export_raw_data(results)
  export_statistics(stats)
  export_comparison(stats)
  
  print(f"\n{'='*80}")
  print("RESUMEN (ms)")
  print(f"{'='*80}\n")
  
  print(f"{'Protocolo':<25} {'Alice':>10} {'Bob':>10} {'Total':>10} {'vs X3DH':>12}")
  print("-" * 80)
  
  x3dh_total = stats["X3DH"]["total"]["mean"]
  for variant_name in variants.keys():
    s = stats[variant_name]
    overhead = s["total"]["mean"] - x3dh_total
    print(f"{variant_name:<25} {s['alice']['mean']:>10.3f} {s['bob']['mean']:>10.3f} "
          f"{s['total']['mean']:>10.3f} {overhead:>+11.3f}")
  
  print(f"\n{'='*80}")
  print("COMPLETADO")
  print(f"{'='*80}")
  print("\nArchivos generados:")
  print("  - benchmark_protocols_raw.csv")
  print("  - benchmark_protocols_stats.csv")
  print("  - benchmark_protocols_comparison.csv")

if __name__ == "__main__":
  main()