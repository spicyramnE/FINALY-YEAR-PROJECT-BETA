import sqlite3
import os

db_path = 'instance/honeypot.db'
if not os.path.exists(db_path):
    db_path = 'honeypot.db'

print(f"Migrating database: {db_path}")

try:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Add columns to attack_log table
    columns_to_add = [
        ('host_score', 'REAL DEFAULT 0.0'),
        ('network_score', 'REAL DEFAULT 0.0'),
        ('final_score', 'REAL DEFAULT 0.0'),
        ('model_label', 'TEXT')
    ]

    for col_name, col_type in columns_to_add:
        try:
            cursor.execute(f"ALTER TABLE attack_log ADD COLUMN {col_name} {col_type}")
            print(f"Added column {col_name}")
        except sqlite3.OperationalError as e:
            if 'duplicate column name' in str(e).lower():
                print(f"Column {col_name} already exists.")
            else:
                print(f"Error adding column {col_name}: {e}")

    conn.commit()
    conn.close()
    print("Migration complete!")

except Exception as e:
    print(f"Migration failed: {e}")
