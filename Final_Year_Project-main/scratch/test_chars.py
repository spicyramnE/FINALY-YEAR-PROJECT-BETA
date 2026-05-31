payload = "username: admin | password: ' or '1'='1"
pattern = "'or"

print(f"Payload: [{payload}]")
print(f"Pattern: [{pattern}]")
print(f"Result: {pattern in payload}")

# Let's check characters
print("Payload chars:", [ord(c) for c in payload])
print("Pattern chars:", [ord(c) for c in pattern])
