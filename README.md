# TFG — Protocolo PQXDH Mejorado con Criptografía Post-Cuántica

> Trabajo de Fin de Grado · Implementación y benchmarking de protocolos de acuerdo de clave resistentes a computación cuántica: X3DH, PQXDH y una versión hardened con KEMs híbridos (Kyber1024 + NTRU) y firma doble (Ed25519 + ML-DSA-87).



## Requisitos del sistema

- **SO**: Linux (probado en Ubuntu 22.04 / 24.04)
- **Python**: 3.10 o superior
- **CMake**: 3.20 o superior
- **GCC / Clang**: con soporte C11
- **Git**

---

## Instalación paso a paso

### 1. Clonar este repositorio

```bash
git clone https://github.com/<JavierG4>/HibridoTFG.git
cd HibridoTFG
```

### 2. Crear y activar entorno virtual Python

```bash
python3 -m venv venv
source venv/bin/activate
```


### 3. Instalar dependencias Python clásicas

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Instalar liboqs (librería C de algoritmos post-cuánticos)

liboqs no está en PyPI; hay que compilarla desde fuente.

```bash
# 4.1 Clonar el repositorio de liboqs
git clone https://github.com/open-quantum-safe/liboqs.git
cd liboqs

# 4.2 Crear directorio de build
mkdir build && cd build

# 4.3 Configurar con CMake (build_shared_libs para que Python pueda enlazar)
cmake -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=/usr/local ..

# 4.4 Compilar usando todos los núcleos disponibles
make -j$(nproc)

# 4.5 Instalar en el sistema
sudo make install
sudo ldconfig

# 4.6 Verificar instalación
ls /usr/local/lib | grep oqs
ldconfig -p | grep oqs

# Volver a la raíz del proyecto
cd ~/TFG-PQXDH
```

### 5. Instalar liboqs-python (bindings Python)

```bash
git clone https://github.com/open-quantum-safe/liboqs-python.git
cd liboqs-python

# Con el entorno virtual activado:
pip install .

cd ..
```

### 6. Verificar instalación completa

```bash
python3 -c "
import cryptography; print('cryptography:', cryptography.__version__)
import nacl; print('PyNaCl:', nacl.__version__)
import oqs; print('liboqs-python: OK')
kem = oqs.KeyEncapsulation('Kyber1024')
pk = kem.generate_keypair()
print('Kyber1024 KeyGen: OK (' + str(len(pk)) + ' bytes)')
kem.free()
"
```

Deberías ver algo como:
```
cryptography: 43.x.x
PyNaCl: 1.5.x
liboqs-python: OK
Kyber1024 KeyGen: OK (1568 bytes)
```

---

## Ejecución

### Servidor

En una terminal (con el venv activado):

```bash
python3 src/server.py
```

### Clientes

En terminales separadas (con el venv activado):

```bash
# Cliente X3DH
python3 src/x3dh_client.py

# Cliente PQXDH (Signal spec)
python3 src/pqxdh_client.py

# Cliente PQXDH Mejorado
python3 src/pqxdh_mio.py
```

Una vez iniciado cada cliente, se pedirá un nombre de usuario. Comandos disponibles en el prompt:
- `list` — listar usuarios conectados
- `send` — enviar mensaje cifrado a otro usuario
- `quit` — desconectar

### Benchmarks

```bash
# Benchmark de protocolos completo (X3DH vs PQXDH vs Mejorado)
python3 benchmarks/bench_protocolos.py

# Benchmark de tamaños de mensaje y overhead de red
python3 benchmarks/bench.py

# Benchmark individual de KEMs y firmas post-cuánticas
python3 benchmarks/benchmark_algoritmos.py
```

Los resultados se exportan automáticamente en CSV en el directorio donde se ejecuten.

