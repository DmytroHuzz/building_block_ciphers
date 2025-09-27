import hmac
import hashlib

def prg_double(seed):
    """
    HMAC-based Pseudo-Random Generator commonly used in modern ciphers
    
    Args:
        seed (bytes): The seed value
        
    Returns:
        bytes: Random bytes twice the length of the seed
    """
    length = len(seed) * 2
    
    output = b''
    counter = 0
    
    # Generate output until we have enough bytes
    while len(output) < length:
        counter_bytes = counter.to_bytes(4, byteorder='big')
        h = hmac.new(seed, counter_bytes, hashlib.sha256)
        output += h.digest()
        counter += 1    
    return output[:length]

# Example usage
if __name__ == "__main__":
    seed = "hello world"
    random_str = prg_double(seed.encode('utf-8'))
    print(f"Seed: {seed}")
    print(f"Seed length (bytes) (length {len(seed.encode('utf-8'))}): {seed.encode('utf-8')}")
    print(f"Random string (bytes) (length {len(random_str)}): {random_str}")