"""
IT32023 - Information Assurance and Network Security
Assignment 01 - Cryptography (Python + OOP)
"""

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from collections import Counter

# ==================== QUESTION 01 ====================

class KamasutraCipher:
    """Implementation of Kamasutra Substitution Cipher"""
    
    def __init__(self, key):
        """
        Initialize the cipher with a key
        :param key: 26-character string representing the cipher alphabet
        """
        self.key = key.upper()
        self.alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        
    def encrypt(self, plaintext):
        """
        Encrypt plaintext using Kamasutra cipher
        :param plaintext: Text to encrypt
        :return: Encrypted ciphertext
        """
        ciphertext = ""
        for char in plaintext.upper():
            if char in self.alphabet:
                index = self.alphabet.index(char)
                ciphertext += self.key[index]
            else:
                ciphertext += char  # Keep spaces and special characters
        return ciphertext
    
    def decrypt(self, ciphertext):
        """
        Decrypt ciphertext using Kamasutra cipher
        :param ciphertext: Text to decrypt
        :return: Decrypted plaintext
        """
        plaintext = ""
        for char in ciphertext.upper():
            if char in self.key:
                index = self.key.index(char)
                plaintext += self.alphabet[index]
            else:
                plaintext += char
        return plaintext


class ModularCipher:
    """Implementation of Modular Arithmetic Cipher"""
    
    def __init__(self, multiplier=7, shift=6, modulus=26):
        """
        Initialize the cipher with modular function parameters
        :param multiplier: Coefficient for x
        :param shift: Additive constant
        :param modulus: Modulus value (26 for alphabet)
        """
        self.multiplier = multiplier
        self.shift = shift
        self.modulus = modulus
        self.alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        
    def encrypt(self, plaintext):
        """
        Encrypt plaintext using f(x) = (7x + 6) mod 26
        :param plaintext: Text to encrypt
        :return: Encrypted ciphertext
        """
        ciphertext = ""
        for char in plaintext.upper():
            if char in self.alphabet:
                x = self.alphabet.index(char)
                # Apply the function f(x) = (7x + 6) mod 26
                encrypted_value = (self.multiplier * x + self.shift) % self.modulus
                ciphertext += self.alphabet[encrypted_value]
            else:
                ciphertext += char  # Keep spaces and special characters
        return ciphertext
    
    def decrypt(self, ciphertext):
        """
        Decrypt ciphertext using modular inverse
        :param ciphertext: Text to decrypt
        :return: Decrypted plaintext
        """
        # Find modular inverse of multiplier
        mod_inverse = self._mod_inverse(self.multiplier, self.modulus)
        
        plaintext = ""
        for char in ciphertext.upper():
            if char in self.alphabet:
                y = self.alphabet.index(char)
                # Apply inverse function: x = (y - 6) * mod_inverse mod 26
                decrypted_value = (mod_inverse * (y - self.shift)) % self.modulus
                plaintext += self.alphabet[decrypted_value]
            else:
                plaintext += char
        return plaintext
    
    def _mod_inverse(self, a, m):
        """Calculate modular multiplicative inverse using Extended Euclidean Algorithm"""
        def extended_gcd(a, b):
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y
        
        _, x, _ = extended_gcd(a % m, m)
        return (x % m + m) % m


class FrequencyAnalyzer:
    """Perform frequency analysis on ciphertext"""
    
    def __init__(self):
        self.alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    
    def analyze(self, text):
        """
        Analyze frequency of letters in text
        :param text: Text to analyze
        :return: Dictionary with letter frequencies (as percentages)
        """
        # Remove spaces and convert to uppercase
        clean_text = ''.join([c for c in text.upper() if c in self.alphabet])
        
        # Count occurrences
        total_letters = len(clean_text)
        if total_letters == 0:
            return {letter: 0.0 for letter in self.alphabet}
        
        counter = Counter(clean_text)
        
        # Calculate percentages
        frequencies = {}
        for letter in self.alphabet:
            count = counter.get(letter, 0)
            frequencies[letter] = (count / total_letters) * 100
        
        return frequencies
    
    def plot_histogram(self, frequencies, title, filename):
        """
        Plot histogram of letter frequencies
        :param frequencies: Dictionary of letter frequencies
        :param title: Title for the plot
        :param filename: Filename to save the plot
        """
        letters = list(frequencies.keys())
        percentages = list(frequencies.values())
        
        plt.figure(figsize=(14, 6))
        bars = plt.bar(letters, percentages, color='steelblue', edgecolor='black')
        
        # Add percentage labels on top of bars
        for i, (bar, percentage) in enumerate(zip(bars, percentages)):
            if percentage > 0:
                plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.5,
                        f'{percentage:.1f}%', ha='center', va='bottom', fontsize=8)
        
        plt.xlabel('Letters', fontsize=12)
        plt.ylabel('Frequency (%)', fontsize=12)
        plt.title(title, fontsize=14, fontweight='bold')
        plt.ylim(0, max(percentages) * 1.2 if max(percentages) > 0 else 10)
        plt.grid(axis='y', alpha=0.3)
        plt.tight_layout()
        plt.savefig(filename, dpi=300, bbox_inches='tight')
        plt.close()
        print(f"Histogram saved as: {filename}")


# ==================== QUESTION 02 ====================

class EllipticCurve:
    """Elliptic Curve implementation for y^2 = x^3 + ax + b (mod p)"""
    
    def __init__(self, a, b, p):
        """
        Initialize elliptic curve parameters
        :param a: Coefficient a in the curve equation
        :param b: Coefficient b in the curve equation
        :param p: Prime modulus
        """
        self.a = a
        self.b = b
        self.p = p
        
        # Check if the curve is valid (discriminant != 0)
        discriminant = (4 * a**3 + 27 * b**2) % p
        if discriminant == 0:
            raise ValueError("Invalid curve: discriminant is zero")
    
    def is_on_curve(self, point):
        """
        Check if a point lies on the elliptic curve
        :param point: Tuple (x, y) or None for point at infinity
        :return: Boolean
        """
        if point is None:  # Point at infinity
            return True
        
        x, y = point
        return (y**2 - (x**3 + self.a * x + self.b)) % self.p == 0
    
    def point_addition(self, P, Q):
        """
        Add two points on the elliptic curve
        :param P: First point (x, y) or None
        :param Q: Second point (x, y) or None
        :return: Resulting point
        """
        # Handle point at infinity
        if P is None:
            return Q
        if Q is None:
            return P
        
        x1, y1 = P
        x2, y2 = Q
        
        # Point doubling
        if P == Q:
            if y1 == 0:
                return None  # Point at infinity
            
            # Calculate slope for point doubling
            numerator = (3 * x1**2 + self.a) % self.p
            denominator = (2 * y1) % self.p
            slope = (numerator * self._mod_inverse(denominator, self.p)) % self.p
        else:
            # Point addition (P != Q)
            if x1 == x2:
                return None  # Point at infinity
            
            # Calculate slope for point addition
            numerator = (y2 - y1) % self.p
            denominator = (x2 - x1) % self.p
            slope = (numerator * self._mod_inverse(denominator, self.p)) % self.p
        
        # Calculate new point
        x3 = (slope**2 - x1 - x2) % self.p
        y3 = (slope * (x1 - x3) - y1) % self.p
        
        return (x3, y3)
    
    def scalar_multiplication(self, k, P):
        """
        Multiply a point P by scalar k using double-and-add algorithm
        :param k: Scalar (integer)
        :param P: Point on the curve
        :return: k*P
        """
        if k == 0:
            return None  # Point at infinity
        
        if k < 0:
            # Negative scalar: use inverse point
            k = -k
            P = (P[0], -P[1] % self.p)
        
        result = None
        addend = P
        
        while k:
            if k & 1:  # If bit is 1
                result = self.point_addition(result, addend)
            addend = self.point_addition(addend, addend)
            k >>= 1
        
        return result
    
    def _mod_inverse(self, a, m):
        """Calculate modular multiplicative inverse"""
        def extended_gcd(a, b):
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y
        
        _, x, _ = extended_gcd(a % m, m)
        return (x % m + m) % m


class ECDHKeyExchange:
    """Elliptic Curve Diffie-Hellman Key Exchange"""
    
    def __init__(self, curve, base_point):
        """
        Initialize ECDH with curve and base point
        :param curve: EllipticCurve object
        :param base_point: Generator point G
        """
        self.curve = curve
        self.base_point = base_point
        
        if not curve.is_on_curve(base_point):
            raise ValueError("Base point is not on the curve")
    
    def generate_private_key(self, value):
        """
        Generate a private key
        :param value: Integer value for private key
        :return: Private key
        """
        return value
    
    def generate_public_key(self, private_key):
        """
        Generate public key from private key
        :param private_key: Private key (integer)
        :return: Public key (point on curve)
        """
        return self.curve.scalar_multiplication(private_key, self.base_point)
    
    def generate_shared_secret(self, private_key, other_public_key):
        """
        Generate shared secret key
        :param private_key: Own private key
        :param other_public_key: Other party's public key
        :return: Shared secret (point on curve)
        """
        return self.curve.scalar_multiplication(private_key, other_public_key)


# ==================== MAIN EXECUTION ====================

def main():
    print("=" * 80)
    print("IT32023 - Information Assurance and Network Security")
    print("Assignment 01 - Cryptography Implementation")
    print("=" * 80)
    print()
    
    # ========== QUESTION 01 ==========
    print("QUESTION 01: Cryptography with Frequency Analysis")
    print("-" * 80)
    
    # Use your full name here
    plaintext = "SANJEEV"  # Student's full name
    print(f"Plaintext (Your Full Name): {plaintext}")
    print()
    
    # Part (a): Kamasutra Cipher
    print("Part (a): Kamasutra Cipher")
    print("-" * 40)
    key = "GJMQTVZADIORUBCEFHKLNPSWXY"
    kamasutra = KamasutraCipher(key)
    ciphertext_kamasutra = kamasutra.encrypt(plaintext)
    print(f"Key: {key}")
    print(f"Ciphertext (Kamasutra): {ciphertext_kamasutra}")
    print()
    
    # Part (b): Modular Function Cipher
    print("Part (b): Modular Function Cipher f(x) = (7x + 6) mod 26")
    print("-" * 40)
    modular_cipher = ModularCipher(multiplier=7, shift=6, modulus=26)
    ciphertext_modular = modular_cipher.encrypt(plaintext)
    print(f"Ciphertext (Modular): {ciphertext_modular}")
    print()
    
    # Part (c): Frequency Analysis
    print("Part (c): Frequency Analysis and Histograms")
    print("-" * 40)
    analyzer = FrequencyAnalyzer()
    
    # Analyze Kamasutra ciphertext
    freq_kamasutra = analyzer.analyze(ciphertext_kamasutra)
    print("Frequency Analysis - Kamasutra Cipher:")
    for letter, percentage in freq_kamasutra.items():
        if percentage > 0:
            print(f"  {letter}: {percentage:.2f}%")
    
    analyzer.plot_histogram(
        freq_kamasutra,
        f"Frequency Analysis - Kamasutra Cipher\nCiphertext: {ciphertext_kamasutra}",
        "outputs/kamasutra_histogram.png"
    )
    print()
    
    # Analyze Modular ciphertext
    freq_modular = analyzer.analyze(ciphertext_modular)
    print("Frequency Analysis - Modular Cipher:")
    for letter, percentage in freq_modular.items():
        if percentage > 0:
            print(f"  {letter}: {percentage:.2f}%")
    
    analyzer.plot_histogram(
        freq_modular,
        f"Frequency Analysis - Modular Cipher f(x)=(7x+6)mod26\nCiphertext: {ciphertext_modular}",
        "outputs/modular_histogram.png"
    )
    print()
    
    # ========== QUESTION 02 ==========
    print("\n" + "=" * 80)
    print("QUESTION 02: Elliptic Curve Diffie-Hellman (ECDH) Key Exchange")
    print("-" * 80)
    
    # Define elliptic curve parameters
    a = 2
    b = 3
    p = 97  # Prime number
    
    print(f"Elliptic Curve: y² = x³ + {a}x + {b} (mod {p})")
    print()
    
    # Create elliptic curve
    curve = EllipticCurve(a, b, p)
    
    # Choose base point G
    base_point = (3, 6)  # This point lies on the curve
    print(f"Base Point G: {base_point}")
    print(f"Point G is on curve: {curve.is_on_curve(base_point)}")
    print()
    
    # Create ECDH instance
    ecdh = ECDHKeyExchange(curve, base_point)
    
    # Tim's keys
    print("Tim's Key Generation:")
    print("-" * 40)
    tim_private_key = 23  # Tim's private key
    tim_public_key = ecdh.generate_public_key(tim_private_key)
    print(f"Tim's Private Key: {tim_private_key}")
    print(f"Tim's Public Key: {tim_public_key}")
    print()
    
    # Stephen's keys
    print("Stephen's Key Generation:")
    print("-" * 40)
    stephen_private_key = 17  # Stephen's private key
    stephen_public_key = ecdh.generate_public_key(stephen_private_key)
    print(f"Stephen's Private Key: {stephen_private_key}")
    print(f"Stephen's Public Key: {stephen_public_key}")
    print()
    
    # Generate shared secrets
    print("Shared Secret Computation:")
    print("-" * 40)
    tim_shared_secret = ecdh.generate_shared_secret(tim_private_key, stephen_public_key)
    stephen_shared_secret = ecdh.generate_shared_secret(stephen_private_key, tim_public_key)
    
    print(f"Tim's Computed Shared Secret: {tim_shared_secret}")
    print(f"Stephen's Computed Shared Secret: {stephen_shared_secret}")
    print()
    
    # Verify shared secrets match
    print("Verification:")
    print("-" * 40)
    if tim_shared_secret == stephen_shared_secret:
        print("✓ SUCCESS: Both parties computed the same shared secret!")
        print(f"  Shared Secret Key: {tim_shared_secret}")
    else:
        print("✗ ERROR: Shared secrets do not match!")
    
    print("\n" + "=" * 80)
    print("Assignment Completed Successfully!")
    print("=" * 80)


if __name__ == "__main__":
    main()
