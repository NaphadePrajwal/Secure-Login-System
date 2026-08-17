nt("FATAL ERROR: 'serviceAccountKey.json' not found.")
    print("Please download it from your Firebase project settings and place it in the same directory.")
except Exception as e:
    print(f"FATAL ERROR: Failed to initialize Firebase Admin SDK: {e}")
