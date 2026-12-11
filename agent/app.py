import hashlib
import hmac
import secrets
import sqlite3


_ALGORITMO_HASH = "pbkdf2_sha256"
_ITERACOES_PBKDF2 = 600_000
_TAMANHO_SALT = 16
_TAMANHO_HASH = 32


def gerar_hash_senha(senha: str) -> str:
    """Gera um hash PBKDF2 com salt aleatório para armazenar no banco."""
    if not isinstance(senha, str) or not senha:
        raise ValueError("A senha deve ser uma string não vazia.")

    salt = secrets.token_bytes(_TAMANHO_SALT)
    derivado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2,
        dklen=_TAMANHO_HASH,
    )
    return f"{_ALGORITMO_HASH}${_ITERACOES_PBKDF2}${salt.hex()}${derivado.hex()}"


def verificar_senha(senha: str, hash_armazenado: str) -> bool:
    """Verifica apenas hashes no formato gerado por gerar_hash_senha."""
    if not isinstance(senha, str) or not isinstance(hash_armazenado, str):
        return False

    try:
        algoritmo, iteracoes, salt_hex, derivado_hex = hash_armazenado.split("$")
        if (
            algoritmo != _ALGORITMO_HASH
            or int(iteracoes) != _ITERACOES_PBKDF2
            or len(salt_hex) != _TAMANHO_SALT * 2
            or len(derivado_hex) != _TAMANHO_HASH * 2
        ):
            return False
        salt = bytes.fromhex(salt_hex)
        derivado_armazenado = bytes.fromhex(derivado_hex)
    except (ValueError, TypeError):
        return False

    derivado_informado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2,
        dklen=_TAMANHO_HASH,
    )
    return hmac.compare_digest(derivado_informado, derivado_armazenado)


def fazer_login(usuario: str, senha: str) -> str:
    conexao = sqlite3.connect("banco_de_dados.db")
    try:
        cursor = conexao.execute(
            "SELECT senha FROM usuarios WHERE usuario = ? LIMIT 1",
            (usuario,),
        )
        resultado = cursor.fetchone()
    finally:
        conexao.close()

    if resultado and verificar_senha(senha, resultado[0]):
        return "Acesso Permitido!"
    return "Acesso Negado!"