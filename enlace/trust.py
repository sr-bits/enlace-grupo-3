"""Gestão de confiança (RF4, RF5, RF7): TOFU, número de segurança, mudança de chave.

Estados: NAO_VERIFICADO -> VERIFICADO; qualquer -> CHAVE_ALTERADA ao ver outra IK.
TODO: número de segurança = SHA-256("enlace/v1/fp" || min(IK) || max(IK)).
"""
