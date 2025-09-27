#!/usr/bin/env python3
from prf import prf


class PRP:
    def __init__(self, key, rounds=4):
        """Initialize PRP with a key and number of rounds.
        
        Args:
            key (bytes): The secret key (must be exactly 16 bytes/128 bits for prf)
            rounds (int): Number of Feistel rounds
        """
        # Ensure key is exactly 16 bytes as required by prf.py
        if len(key) != 16:
            raise ValueError("Key must be exactly 16 bytes (128 bits)")
        self.key = key
        self.rounds = rounds
        
    def _round_function(self, right_half):
        """Round function based on PRF from prf.py.
        
        Args:
            right_half (bytes): Right half of the current state            
        Returns:
            bytes: Output of the round function
        """
        # Use the entire right_half as input to the PRF
        # Convert each byte to its 8-bit binary representation
        if right_half:
            # Convert all bytes to bits
            bits = ''.join(format(byte, '08b') for byte in right_half)
        else:
            # Default if input is empty
            bits = "0000"
            
        # Apply the PRF from prf.py using all bits from right_half
        return prf(self.key, bits)
        
    def encrypt(self, plaintext):
        """Encrypt a block using the Feistel network.
        
        Args:
            plaintext (bytes): Input block to encrypt
            
        Returns:
            bytes: Encrypted block with padding byte if needed
        """  
        # Split the plaintext into two equal halves
        half_size = len(plaintext) // 2
        left = plaintext[:half_size]
        right = plaintext[half_size:]
        
        # Feistel rounds
        for _ in range(self.rounds):
            # Apply round function to right half
            f_output = self._round_function(right)
            # XOR the output with left half
            new_right = bytes(a ^ b for a, b in zip(left, f_output[:half_size]))
            # Swap halves for next round
            left = right
            right = new_right
            
        # For an even number of rounds, we need to swap back for decryption to work properly
        if self.rounds % 2 == 0:
            return right + left
        else:
            return left + right
            
    def decrypt(self, ciphertext):
        """Decrypt a block using the Feistel network.
        
        Args:
            ciphertext (bytes): Input block to decrypt
            
        Returns:
            bytes: Decrypted block with padding removed
        """
        # Split the ciphertext into two equal halves
        half_size = len(ciphertext) // 2
        left = ciphertext[:half_size]
        right = ciphertext[half_size:]
        
        # Feistel rounds in reverse
        for _ in range(self.rounds):
            # Apply round function to right half
            f_output = self._round_function(right)
            # XOR the output with left half
            new_right = bytes(a ^ b for a, b in zip(left, f_output[:half_size]))
            # Swap halves for next round
            left = right
            right = new_right
            
        # For an even number of rounds, we need to swap back
        if self.rounds % 2 == 0:
            decrypted = right + left
        else:
            decrypted = left + right
            
        # Remove padding and return
        return decrypted
            
            
# Example usage
if __name__ == "__main__":
    # Create a 16-byte key (128 bits)
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    
    # Create a PRP instance with 4 rounds
    prp = PRP(key, rounds=4)

    # Create a plaintext (must be same length as key for simplicity and security)
    plaintext = b"This is our test"  # 16 bytes
    
    print(f"Original: {plaintext}")
    print(f"Length: {len(plaintext)} bytes")
    
    # Encrypt
    ciphertext = prp.encrypt(plaintext)
    print(f"Encrypted (hex): {ciphertext.hex()}")
    print(f"Encrypted length: {len(ciphertext)} bytes")
    
    # Decrypt
    decrypted = prp.decrypt(ciphertext)
    print(f"Decrypted: {decrypted}")
    print(f"Decrypted length: {len(decrypted)} bytes")
    
    # Compare byte by byte
    if len(plaintext) == len(decrypted):
        for i in range(len(plaintext)):
            if plaintext[i] != decrypted[i]:
                print(f"Mismatch at position {i}: {plaintext[i]} vs {decrypted[i]}")
    else:
        print(f"Length mismatch: {len(plaintext)} vs {len(decrypted)}")
    
    # Verify
    if plaintext == decrypted:
        print("Success: Encryption/decryption verified!")
    else:
        print("Failed: Decryption didn't match original!")

