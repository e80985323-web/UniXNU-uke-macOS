from pathlib import Path
import os,sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

mode, identity, folder, *names = sys.argv[1:]
cipher = AESGCM(bytes.fromhex(os.environ['UKE_CACHE_KEY']))
cache = Path(folder)
cache.mkdir(parents=True, exist_ok=True)
verified = {}
for name in names:
    source = Path(name)
    blob = cache / (source.name + '.gcm')
    aad = (identity + '/' + source.name).encode()
    if mode == 'save':
        nonce = os.urandom(12)
        blob.write_bytes(nonce + cipher.encrypt(nonce, source.read_bytes(), aad))
    elif mode == 'restore':
        data = blob.read_bytes()
        plain = cipher.decrypt(data[:12], data[12:], aad)
        verified[source] = plain
    else:
        raise ValueError(mode)

for source, plain in verified.items():
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_bytes(plain)
