#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════╗
║         DICTIONARY ATTACK SIMULATOR              ║
║      Ciberseguridad - CETYS Universidad          ║
╚══════════════════════════════════════════════════╝

Este script simula un ataque de diccionario contra
hashes SHA-256 exportados desde la aplicación web.

Uso:
    python3 dictionary_attack.py

Archivos necesarios:
    - users.json     : Exportado desde la página web
    - dictionary.txt : Lista de contraseñas a probar
"""

import hashlib
import json
import sys
import time
import os


def sha256_hash(text: str) -> str:
    """Calcula el hash SHA-256 de un texto."""
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def load_users(filepath: str) -> list:
    """Carga los usuarios desde el archivo JSON exportado."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            users = json.load(f)
        print(f"  ✓ {len(users)} usuario(s) cargado(s) desde {filepath}")
        return users
    except FileNotFoundError:
        print(f"  ✗ Error: No se encontró el archivo '{filepath}'")
        print(f"    → Exporta los usuarios desde la página web primero.")
        sys.exit(1)
    except json.JSONDecodeError:
        print(f"  ✗ Error: El archivo '{filepath}' no tiene formato JSON válido.")
        sys.exit(1)


def load_dictionary(filepath: str) -> list:
    """Carga las palabras del diccionario."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            words = [line.strip() for line in f if line.strip()]
        print(f"  ✓ {len(words)} palabra(s) cargada(s) desde {filepath}")
        return words
    except FileNotFoundError:
        print(f"  ✗ Error: No se encontró el diccionario '{filepath}'")
        sys.exit(1)


def run_attack(users: list, dictionary: list) -> dict:
    """
    Ejecuta el ataque de diccionario.
    Para cada palabra del diccionario, calcula su hash SHA-256
    y lo compara con los hashes almacenados de los usuarios.
    """
    # Crear un mapa de hash -> usuario para búsqueda rápida
    hash_map = {}
    for user in users:
        username = user.get('username', 'desconocido')
        password_hash = user.get('hash', '')
        hash_map[password_hash] = username

    results = {}         # usuario -> contraseña descubierta
    total_attempts = 0
    total_hashes = len(hash_map)
    found_count = 0

    print(f"\n  Intentando {len(dictionary)} palabras contra {total_hashes} hash(es)...\n")

    start_time = time.time()

    for word in dictionary:
        # Calcular el hash SHA-256 de la palabra del diccionario
        word_hash = sha256_hash(word)
        total_attempts += 1

        # Comparar con todos los hashes almacenados
        if word_hash in hash_map:
            username = hash_map[word_hash]
            results[username] = word
            found_count += 1
            print(f"  🔓 ¡ENCONTRADA! Usuario: \"{username}\" → Contraseña: \"{word}\"")
            print(f"     Hash: {word_hash}")

            # Si ya encontramos todas, no seguimos
            if found_count == total_hashes:
                break

    elapsed = time.time() - start_time

    return {
        'results': results,
        'total_attempts': total_attempts,
        'elapsed_time': elapsed,
        'total_users': total_hashes,
        'found_count': found_count,
    }


def print_banner():
    """Imprime el banner del programa."""
    print()
    print("  ╔══════════════════════════════════════════════════╗")
    print("  ║       🔐 DICTIONARY ATTACK SIMULATOR 🔐         ║")
    print("  ║          Ciberseguridad - CETYS                  ║")
    print("  ╚══════════════════════════════════════════════════╝")
    print()


def print_results(attack_data: dict):
    """Imprime los resultados del ataque."""
    results = attack_data['results']
    total = attack_data['total_users']
    found = attack_data['found_count']
    attempts = attack_data['total_attempts']
    elapsed = attack_data['elapsed_time']

    print()
    print("  ┌──────────────────────────────────────────────────┐")
    print("  │              RESULTADOS DEL ATAQUE               │")
    print("  ├──────────────────────────────────────────────────┤")
    print(f"  │  Usuarios analizados:    {total:>6}                  │")
    print(f"  │  Contraseñas encontradas: {found:>5}                  │")
    print(f"  │  Intentos realizados:    {attempts:>6}                  │")
    print(f"  │  Tiempo transcurrido:    {elapsed:>6.4f}s                │")
    print(f"  │  Tasa de éxito:          {(found/total*100) if total > 0 else 0:>5.1f}%                 │")
    print("  └──────────────────────────────────────────────────┘")

    if results:
        print()
        print("  ┌──────────────────────────────────────────────────┐")
        print("  │           CONTRASEÑAS DESCUBIERTAS               │")
        print("  ├──────────────────────────────────────────────────┤")
        for username, password in results.items():
            print(f"  │  {username:<20} → {password:<25} │")
        print("  └──────────────────────────────────────────────────┘")
    else:
        print()
        print("  ⚠ No se encontró ninguna contraseña en el diccionario.")
        print("    Las contraseñas de los usuarios son suficientemente fuertes")
        print("    o no están en este diccionario.")

    print()


def main():
    # Determinar la ruta base (donde está el script)
    base_dir = os.path.dirname(os.path.abspath(__file__))

    users_file = os.path.join(base_dir, 'users.json')
    dictionary_file = os.path.join(base_dir, 'dictionary.txt')

    print_banner()

    print("  [1/3] Cargando usuarios...")
    users = load_users(users_file)

    print("  [2/3] Cargando diccionario...")
    dictionary = load_dictionary(dictionary_file)

    print("  [3/3] Ejecutando ataque de diccionario...")
    attack_data = run_attack(users, dictionary)

    print_results(attack_data)


if __name__ == '__main__':
    main()
