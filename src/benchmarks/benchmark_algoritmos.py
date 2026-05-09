#!/usr/bin/env python3
# ==========================================
# Benchmark de Algoritmos Post-Cuanticos Individuales
# Mide rendimiento de KEMs (Kyber, NTRU) y Firmas (Dilithium)
# Exporta resultados a CSV para analisis
# ==========================================

import oqs
import time
import statistics
import csv
from datetime import datetime

# Configuracion
ITERATIONS = 1000

# Algoritmos a medir
KEMS = [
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
SIGNATURES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]

# -------------------------
# Medicion de KEMs
# -------------------------

def measure_kem_keygen(kem_name, iterations):
  times = []
  for _ in range(iterations):
    start = time.perf_counter()
    with oqs.KeyEncapsulation(kem_name) as kem:
      pk = kem.generate_keypair()
      sk = kem.export_secret_key()
    end = time.perf_counter()
    times.append((end - start) * 1000)
  return times

def measure_kem_encaps(kem_name, iterations):
  with oqs.KeyEncapsulation(kem_name) as kem:
    pk = kem.generate_keypair()
  
  times = []
  for _ in range(iterations):
    start = time.perf_counter()
    with oqs.KeyEncapsulation(kem_name) as kem:
      ct, ss = kem.encap_secret(pk)
    end = time.perf_counter()
    times.append((end - start) * 1000)
  return times

def measure_kem_decaps(kem_name, iterations):
  with oqs.KeyEncapsulation(kem_name) as kem:
    pk = kem.generate_keypair()
    sk = kem.export_secret_key()
  
  with oqs.KeyEncapsulation(kem_name) as kem:
    ct, ss = kem.encap_secret(pk)
  
  times = []
  for _ in range(iterations):
    start = time.perf_counter()
    with oqs.KeyEncapsulation(kem_name, sk) as kem:
      ss_recovered = kem.decap_secret(ct)
    end = time.perf_counter()
    times.append((end - start) * 1000)
  return times

def get_kem_sizes(kem_name):
  with oqs.KeyEncapsulation(kem_name) as kem:
    pk = kem.generate_keypair()
    sk = kem.export_secret_key()
    ct, ss = kem.encap_secret(pk)
    
    return {
      "pk_size": len(pk),
      "sk_size": len(sk),
      "ct_size": len(ct),
      "ss_size": len(ss)
    }

# -------------------------
# Medicion de Firmas
# -------------------------

def measure_sig_keygen(sig_name, iterations):
  times = []
  for _ in range(iterations):
    start = time.perf_counter()
    with oqs.Signature(sig_name) as sig:
      pk = sig.generate_keypair()
      sk = sig.export_secret_key()
    end = time.perf_counter()
    times.append((end - start) * 1000)
  return times

def measure_sig_sign(sig_name, iterations):
  with oqs.Signature(sig_name) as sig:
    pk = sig.generate_keypair()
    sk = sig.export_secret_key()
  
  msg = b"Test message for signing"
  
  times = []
  for _ in range(iterations):
    start = time.perf_counter()
    with oqs.Signature(sig_name, sk) as sig:
      signature = sig.sign(msg)
    end = time.perf_counter()
    times.append((end - start) * 1000)
  return times

def measure_sig_verify(sig_name, iterations):
  with oqs.Signature(sig_name) as sig:
    pk = sig.generate_keypair()
    sk = sig.export_secret_key()
  
  msg = b"Test message for signing"
  
  with oqs.Signature(sig_name, sk) as sig:
    signature = sig.sign(msg)
  
  times = []
  for _ in range(iterations):
    start = time.perf_counter()
    with oqs.Signature(sig_name) as sig:
      is_valid = sig.verify(msg, signature, pk)
    end = time.perf_counter()
    times.append((end - start) * 1000)
  return times

def get_sig_sizes(sig_name):
  with oqs.Signature(sig_name) as sig:
    pk = sig.generate_keypair()
    sk = sig.export_secret_key()
    msg = b"Test message for signing"
    signature = sig.sign(msg)
    
    return {
      "pk_size": len(pk),
      "sk_size": len(sk),
      "sig_size": len(signature)
    }

# -------------------------
# Analisis estadistico
# -------------------------

def compute_stats(times):
  return {
    "mean": statistics.mean(times),
    "median": statistics.median(times),
    "stdev": statistics.stdev(times) if len(times) > 1 else 0,
    "min": min(times),
    "max": max(times),
    "p95": sorted(times)[int(len(times) * 0.95)],
    "p99": sorted(times)[int(len(times) * 0.99)]
  }

# -------------------------
# Exportacion CSV
# -------------------------

def export_kem_results(kem_results, filename="benchmark_kems.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow([
      "Algoritmo", "Operacion",
      "Media_ms", "Mediana_ms", "StdDev_ms", "Min_ms", "Max_ms", "P95_ms", "P99_ms",
      "PK_bytes", "SK_bytes", "CT_bytes", "SS_bytes"
    ])
    
    for kem_name, data in kem_results.items():
      sizes = data["sizes"]
      
      for operation in ["keygen", "encaps", "decaps"]:
        stats = data[operation]
        writer.writerow([
          kem_name,
          operation.capitalize(),
          f"{stats['mean']:.6f}",
          f"{stats['median']:.6f}",
          f"{stats['stdev']:.6f}",
          f"{stats['min']:.6f}",
          f"{stats['max']:.6f}",
          f"{stats['p95']:.6f}",
          f"{stats['p99']:.6f}",
          sizes["pk_size"],
          sizes["sk_size"],
          sizes["ct_size"],
          sizes["ss_size"]
        ])
  
  print(f"KEMs exportados: {filename}")

def export_sig_results(sig_results, filename="benchmark_signatures.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow([
      "Algoritmo", "Operacion",
      "Media_ms", "Mediana_ms", "StdDev_ms", "Min_ms", "Max_ms", "P95_ms", "P99_ms",
      "PK_bytes", "SK_bytes", "Sig_bytes"
    ])
    
    for sig_name, data in sig_results.items():
      sizes = data["sizes"]
      
      for operation in ["keygen", "sign", "verify"]:
        stats = data[operation]
        writer.writerow([
          sig_name,
          operation.capitalize(),
          f"{stats['mean']:.6f}",
          f"{stats['median']:.6f}",
          f"{stats['stdev']:.6f}",
          f"{stats['min']:.6f}",
          f"{stats['max']:.6f}",
          f"{stats['p95']:.6f}",
          f"{stats['p99']:.6f}",
          sizes["pk_size"],
          sizes["sk_size"],
          sizes["sig_size"]
        ])
  
  print(f"Firmas exportadas: {filename}")

def export_kem_comparison(kem_results, filename="benchmark_kems_comparison.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow([
      "Algoritmo",
      "KeyGen_ms", "Encaps_ms", "Decaps_ms", "Total_ms",
      "PK_bytes", "SK_bytes", "CT_bytes"
    ])
    
    for kem_name, data in kem_results.items():
      keygen_mean = data["keygen"]["mean"]
      encaps_mean = data["encaps"]["mean"]
      decaps_mean = data["decaps"]["mean"]
      total_mean = keygen_mean + encaps_mean + decaps_mean
      
      sizes = data["sizes"]
      
      writer.writerow([
        kem_name,
        f"{keygen_mean:.6f}",
        f"{encaps_mean:.6f}",
        f"{decaps_mean:.6f}",
        f"{total_mean:.6f}",
        sizes["pk_size"],
        sizes["sk_size"],
        sizes["ct_size"]
      ])
  
  print(f"Comparacion KEMs exportada: {filename}")

def export_sig_comparison(sig_results, filename="benchmark_signatures_comparison.csv"):
  with open(filename, 'w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    
    writer.writerow([
      "Algoritmo",
      "KeyGen_ms", "Sign_ms", "Verify_ms", "Total_ms",
      "PK_bytes", "SK_bytes", "Sig_bytes"
    ])
    
    for sig_name, data in sig_results.items():
      keygen_mean = data["keygen"]["mean"]
      sign_mean = data["sign"]["mean"]
      verify_mean = data["verify"]["mean"]
      total_mean = keygen_mean + sign_mean + verify_mean
      
      sizes = data["sizes"]
      
      writer.writerow([
        sig_name,
        f"{keygen_mean:.6f}",
        f"{sign_mean:.6f}",
        f"{verify_mean:.6f}",
        f"{total_mean:.6f}",
        sizes["pk_size"],
        sizes["sk_size"],
        sizes["sig_size"]
      ])
  
  print(f"Comparacion firmas exportada: {filename}")

# -------------------------
# Main
# -------------------------

def main():
  print("=" * 80)
  print("BENCHMARK DE ALGORITMOS POST-CUANTICOS")
  print("=" * 80)
  print(f"Iteraciones: {ITERATIONS}")
  print(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
  
  # Medir KEMs
  print(f"\n{'='*80}")
  print("MIDIENDO KEMs")
  print(f"{'='*80}")
  
  kem_results = {}
  
  for kem_name in KEMS:
    print(f"\n{kem_name}:")
    
    print(f"  Obteniendo tamanos...")
    sizes = get_kem_sizes(kem_name)
    
    print(f"  Midiendo KeyGen ({ITERATIONS} iteraciones)...")
    keygen_times = measure_kem_keygen(kem_name, ITERATIONS)
    
    print(f"  Midiendo Encaps ({ITERATIONS} iteraciones)...")
    encaps_times = measure_kem_encaps(kem_name, ITERATIONS)
    
    print(f"  Midiendo Decaps ({ITERATIONS} iteraciones)...")
    decaps_times = measure_kem_decaps(kem_name, ITERATIONS)
    
    kem_results[kem_name] = {
      "sizes": sizes,
      "keygen": compute_stats(keygen_times),
      "encaps": compute_stats(encaps_times),
      "decaps": compute_stats(decaps_times)
    }
    
    print(f"  Completado")
    print(f"    KeyGen: {kem_results[kem_name]['keygen']['mean']:.3f} ms")
    print(f"    Encaps: {kem_results[kem_name]['encaps']['mean']:.3f} ms")
    print(f"    Decaps: {kem_results[kem_name]['decaps']['mean']:.3f} ms")
  
  # Medir Firmas
  print(f"\n{'='*80}")
  print("MIDIENDO FIRMAS")
  print(f"{'='*80}")
  
  sig_results = {}
  
  for sig_name in SIGNATURES:
    print(f"\n{sig_name}:")
    
    print(f"  Obteniendo tamanos...")
    sizes = get_sig_sizes(sig_name)
    
    print(f"  Midiendo KeyGen ({ITERATIONS} iteraciones)...")
    keygen_times = measure_sig_keygen(sig_name, ITERATIONS)
    
    print(f"  Midiendo Sign ({ITERATIONS} iteraciones)...")
    sign_times = measure_sig_sign(sig_name, ITERATIONS)
    
    print(f"  Midiendo Verify ({ITERATIONS} iteraciones)...")
    verify_times = measure_sig_verify(sig_name, ITERATIONS)
    
    sig_results[sig_name] = {
      "sizes": sizes,
      "keygen": compute_stats(keygen_times),
      "sign": compute_stats(sign_times),
      "verify": compute_stats(verify_times)
    }
    
    print(f"  Completado")
    print(f"    KeyGen: {sig_results[sig_name]['keygen']['mean']:.3f} ms")
    print(f"    Sign: {sig_results[sig_name]['sign']['mean']:.3f} ms")
    print(f"    Verify: {sig_results[sig_name]['verify']['mean']:.3f} ms")
  
  # Exportar resultados
  print(f"\n{'='*80}")
  print("EXPORTANDO RESULTADOS")
  print(f"{'='*80}\n")
  
  export_kem_results(kem_results)
  export_sig_results(sig_results)
  export_kem_comparison(kem_results)
  export_sig_comparison(sig_results)
  
  # Mostrar resumen
  print(f"\n{'='*80}")
  print("RESUMEN KEMs (ms)")
  print(f"{'='*80}\n")
  
  print(f"{'Algoritmo':<25} {'KeyGen':>10} {'Encaps':>10} {'Decaps':>10} {'Total':>10}")
  print("-" * 80)
  for kem_name in KEMS:
    r = kem_results[kem_name]
    total = r["keygen"]["mean"] + r["encaps"]["mean"] + r["decaps"]["mean"]
    print(f"{kem_name:<25} {r['keygen']['mean']:>10.3f} {r['encaps']['mean']:>10.3f} "
          f"{r['decaps']['mean']:>10.3f} {total:>10.3f}")
  
  print(f"\n{'='*80}")
  print("RESUMEN FIRMAS (ms)")
  print(f"{'='*80}\n")
  
  print(f"{'Algoritmo':<25} {'KeyGen':>10} {'Sign':>10} {'Verify':>10} {'Total':>10}")
  print("-" * 80)
  for sig_name in SIGNATURES:
    r = sig_results[sig_name]
    total = r["keygen"]["mean"] + r["sign"]["mean"] + r["verify"]["mean"]
    print(f"{sig_name:<25} {r['keygen']['mean']:>10.3f} {r['sign']['mean']:>10.3f} "
          f"{r['verify']['mean']:>10.3f} {total:>10.3f}")
  
  print(f"\n{'='*80}")
  print("COMPLETADO")
  print(f"{'='*80}")
  print("\nArchivos generados:")
  print("  - benchmark_kems.csv")
  print("  - benchmark_signatures.csv")
  print("  - benchmark_kems_comparison.csv")
  print("  - benchmark_signatures_comparison.csv")

if __name__ == "__main__":
  main()