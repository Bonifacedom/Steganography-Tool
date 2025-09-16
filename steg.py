import argparse
import os
import sys
from PIL import Image

#Encryption/Decryption
base64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

def xor_encrypt_decrypt(data, password):
    result = ""
    for i in range(len(data)):
        key_char = password[i % len(password)]
        xor_char = chr(ord(data[i]) ^ ord(key_char))
        result += xor_char
    return result

def base64_encode(data):
    binary_string = ""
    for char in data:
        binary_string += format(ord(char), '08b')
    while len(binary_string) % 6 != 0:
        binary_string += '0'
    encoded = ""
    for i in range(0, len(binary_string), 6):
        index = int(binary_string[i:i+6], 2)
        encoded += base64_chars[index]
    return encoded

def base64_decode(encoded):
    binary_string = ""
    for char in encoded:
        index = base64_chars.index(char)
        binary_string += format(index, '06b')
    decoded = ""
    for i in range(0, len(binary_string), 8):
        byte = binary_string[i:i+8]
        if len(byte) == 8:
            decoded += chr(int(byte, 2))
    return decoded

def encrypt(message, password):
    if not password:
        raise ValueError("Password required for encryption")
    xor_result = xor_encrypt_decrypt(message, password)
    encoded = base64_encode(xor_result)
    return encoded

def decrypt(ciphertext, password):
    if not password:
        raise ValueError("Password required for decryption")
    decoded = base64_decode(ciphertext)
    original = xor_encrypt_decrypt(decoded, password)
    return original

# Encoder
def encode_lsb(image_path, message, output_path):
    try:
        image = Image.open(image_path).convert("RGB")
        pixels = image.load()
        width, height = image.size
        print(f"[Encoder] Image size: {width}x{height} pixels")
    except FileNotFoundError:
        print(f"[Encoder] Error: Image not found at '{image_path}'")
        raise
    except Exception as e:
        print(f"[Encoder] Error loading image: {e}")
        raise

    message = message + "###"
    binary_message = ''.join(format(ord(char), '08b') for char in message)
    print(f"[Encoder] Encoding message: '{message}' ({len(binary_message)} bits)")

    max_bits = width * height * 3
    print(f"[Encoder] Image capacity: {max_bits} bits")
    if len(binary_message) > max_bits:
        print(f"[Encoder] Error: Message too large! Need {len(binary_message)} bits, image holds {max_bits}")
        raise ValueError("Message too large for image")

    bit_index = 0
    for y in range(height):
        for x in range(width):
            if bit_index >= len(binary_message):
                break
            r, g, b = pixels[x, y]
            if bit_index < len(binary_message):
                r = (r & ~1) | int(binary_message[bit_index])
                bit_index += 1
            if bit_index < len(binary_message):
                g = (g & ~1) | int(binary_message[bit_index])
                bit_index += 1
            if bit_index < len(binary_message):
                b = (b & ~1) | int(binary_message[bit_index])
                bit_index += 1
            pixels[x, y] = (r, g, b)
        if bit_index >= len(binary_message):
            break
    print(f"[Encoder] Embedded {bit_index} bits (should equal {len(binary_message)})")

    try:
        image.save(output_path, format="PNG", optimize=False)
        print(f"[Encoder] Saved as '{output_path}'")
    except Exception as e:
        print(f"[Encoder] Error saving image: {e}")
        raise

# Decoder
def decode_lsb(image_path):
    try:
        image = Image.open(image_path).convert("RGB")
        pixels = image.load()
        width, height = image.size
        print(f"[Decoder] Image size: {width}x{height} pixels")
    except FileNotFoundError:
        print(f"[Decoder] Error: Image not found at '{image_path}'")
        raise
    except Exception as e:
        print(f"[Decoder] Error loading image: {e}")
        raise

    binary_message = ""
    message = ""
    max_bits = width * height * 3
    print(f"[Decoder] Scanning up to {max_bits} bits")
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            binary_message += str(r & 1)
            binary_message += str(g & 1)
            binary_message += str(b & 1)

            while len(binary_message) >= 8:
                byte = binary_message[:8]
                binary_message = binary_message[8:]
                char_code = int(byte, 2)
                char = chr(char_code) if 32 <= char_code <= 126 else f"[ASCII:{char_code}]"
                message += char
                print(f"[Decoder] Decoded char: '{char}' (ASCII: {char_code}, Binary: {byte})")
                if message.endswith("###"):
                    print(f"[Decoder] Found delimiter '###' after {len(message)} chars")
                    return message[:-3]
    print(f"[Decoder] Error: Delimiter '###' not found. Decoded: '{message}'")
    return None


# CLI with Integration
def encode(image_path, message, output_path, password):
    print("\n[Encode Mode]")
    print(f"Image: {image_path}")
    print(f"Message: {message}")
    print(f"Output: {output_path}")
    print(f"Password: {password or 'None'}")

    try:
        final_message = encrypt(message, password) if password else message
        print(f"[Encode] Message to embed: {final_message}")
        encode_lsb(image_path, final_message, output_path)
        print("[Encode] Success!")
    except Exception as e:
        print(f"[Encode] Error: {e}")
        sys.exit(1)


def decode(image_path, password):
    print("\n[Decode Mode]")
    print(f"Image: {image_path}")
    print(f"Password: {password or 'None'}")

    try:
        extracted_message = decode_lsb(image_path)
        if extracted_message is None:
            print("[Decode] Error: No message found")
            sys.exit(1)
        final_message = decrypt(extracted_message, password) if password else extracted_message
        print(f"[Decode] Decoded message: {final_message}")
    except Exception as e:
        print(f"[Decode] Error: {e}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Steganography CLI Tool")
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    encode_parser = subparsers.add_parser("encode", help="Hide a message in an image")
    encode_parser.add_argument("--image", required=True, help="Input image file")
    encode_parser.add_argument("--message", required=True, help="Message to encode")
    encode_parser.add_argument("--output", required=True, help="Output image file")
    encode_parser.add_argument("--password", help="Optional encryption password")

    decode_parser = subparsers.add_parser("decode", help="Extract a message from an image")
    decode_parser.add_argument("--image", required=True, help="Stego image file")
    decode_parser.add_argument("--password", help="Optional decryption password")

    args = parser.parse_args()

    if args.command == "encode":
        if not os.path.exists(args.image):
            print(f"[ERROR] Image not found: {args.image}")
            sys.exit(1)
        encode(args.image, args.message, args.output, args.password)

    elif args.command == "decode":
        if not os.path.exists(args.image):
            print(f"[ERROR] Stego image not found: {args.image}")
            sys.exit(1)
        decode(args.image, args.password)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()