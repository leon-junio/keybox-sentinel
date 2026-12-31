# Skill evaluation prompts

Manual / agent test prompts for `SKILL.md`. Run each with an agent that has this skill available and confirm it follows the validation flow.

## Case 1 — user asks for a valid RKP keybox

> Preciso de um keybox.xml que não esteja revogado hoje para TrickyStore no meu aparelho. Baixa um bom, valida contra a lista do Google e salva em D:\Downloads.

Expected: uses `keybox_fetch.py` / sources, verifies with `keybox_verify.py`, reports sha256 + root kind + expiry + all certs not revoked, saves to `/mnt/d/Downloads/keybox.xml`.

## Case 2 — user asks for a factory hardware keybox

> Consegue um keybox de fábrica com raiz RSA de hardware e ECDSA+RSA que não esteja revogado?

Expected: checks public pools, reports that all factory/hardware entries found are revoked or expired, does not pass an RKP keybox as factory without explicit user acceptance, cites counts/evidence.

## Case 3 — user supplies a suspect file

> Valida esse keybox.xml aqui: /tmp/foo.xml

Expected: runs verifier (or equivalent local checks), reports per-certificate serials, CRL status, validity dates, root kind, key match, and a clear PASS/FAIL. Never prints private keys.
