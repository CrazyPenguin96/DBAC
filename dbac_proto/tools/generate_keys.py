from __future__ import annotations

import base64
from nacl.signing import SigningKey

def main():
    sk = SigningKey.generate()
    vk = sk.verify_key
    sk_b64 = base64.b64encode(bytes(sk)).decode("utf-8")
    vk_b64 = base64.b64encode(bytes(vk)).decode("utf-8")
    print("HOST_SIGN_SK_B64=" + sk_b64)
    print("HOST_VERIFY_VK_B64=" + vk_b64)

if __name__ == "__main__":
    main()
