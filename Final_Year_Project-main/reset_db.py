import pyodbc
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

def drop_database():
    try:
        # Connect to master database
        conn_str = "DRIVER={ODBC Driver 17 for SQL Server};SERVER=DESKTOP-E601FSB\\SQLEXPRESS;Trusted_Connection=yes;"
        conn = pyodbc.connect(conn_str, autocommit=True)
        cursor = conn.cursor()
        
        # Drop the database if it exists
        cursor.execute("""
        IF EXISTS (SELECT name FROM master.dbo.sysdatabases WHERE name = 'CyberDeceptionDB')
        BEGIN
            ALTER DATABASE CyberDeceptionDB SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
            DROP DATABASE CyberDeceptionDB;
            PRINT 'Database CyberDeceptionDB dropped successfully.';
        END
        ELSE
            PRINT 'Database CyberDeceptionDB does not exist.';
        """)
        
        print("Database reset complete.")
        
    except Exception as e:
        print(f"Error resetting database: {e}")
    finally:
        if 'conn' in locals():
            conn.close()

if __name__ == "__main__":
    print("Resetting database...")
    drop_database()
    print("You can now run 'python init_db.py' to recreate the database.")
