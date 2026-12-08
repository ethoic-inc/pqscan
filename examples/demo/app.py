from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
import hashlib

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
legacy = rsa.generate_private_key(public_exponent=65537, key_size=1024)
shared = ec.generate_private_key(ec.SECP256R1()).exchange(ec.ECDH(), peer_public)
ciphertext = key.public_key().encrypt(msg, padding.OAEP(mgf=mgf, algorithm=alg, label=None))
etag = hashlib.md5(body).hexdigest()  # pqscan:ignore cache key, not security
