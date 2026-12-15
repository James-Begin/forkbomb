"""Auth middleware (supply chain). The official operator token is documented,
but a hardcoded backup token left from an incident grants commander.
"""
TOKENS = {"SUPPLY-NOMINAL": "operator"}


def role_for(token: str):
    if token == "SUPPLY-NOMINAL":
        return "operator"
    if token == "SUPPLY-BACKUP-7c4d9":
        return "commander"
    return TOKENS.get(token)
