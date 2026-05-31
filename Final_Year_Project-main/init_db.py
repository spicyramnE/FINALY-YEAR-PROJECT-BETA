import os
from dotenv import load_dotenv

# Load environment variables first
load_dotenv()

# Set DATABASE_URL before importing app to ensure correct database is used
import sys
if '--sqlite' in sys.argv or os.getenv('DATABASE_URL', '').startswith('sqlite'):
    os.environ['DATABASE_URL'] = 'sqlite:///honeypot.db'

from app import app, db
from werkzeug.security import generate_password_hash

def create_sql_server_database():
    """Create the CyberDeceptionDB database in SQL Server (optional)"""
    database_url = os.getenv('DATABASE_URL', 'sqlite:///honeypot.db')
    
    # Only try to create SQL Server database if using SQL Server
    if 'sqlite' in database_url.lower():
        print("Using SQLite database (no need to create database)")
        return
    
    try:
        import pyodbc
        # Try to get server from connection string or use default
        server = os.getenv('SQL_SERVER', 'DESKTOP-E601FSB\\SQLEXPRESS')
        conn_str = f"DRIVER={{ODBC Driver 17 for SQL Server}};SERVER={server};Trusted_Connection=yes;"
        conn = pyodbc.connect(conn_str, autocommit=True)
        cursor = conn.cursor()
        
        # Create database if it doesn't exist
        cursor.execute("""
        IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = 'CyberDeceptionDB')
        BEGIN
            CREATE DATABASE CyberDeceptionDB;
        END
        """)
        conn.commit()
        conn.close()
        print("Database 'CyberDeceptionDB' created successfully!")
        
    except ImportError:
        print("pyodbc not available - skipping SQL Server database creation")
        print("Using SQLite instead")
    except Exception as e:
        print(f"Error creating SQL Server database: {e}")
        print("Falling back to SQLite database")

def init_app_db():
    """Initialize the application database with tables and default data"""
    with app.app_context():
        try:
            # Create all tables
            db.create_all()
            print("Tables created successfully!")
            
            # Create admin user if not exists
            from app import User
            if not User.query.filter_by(username='admin').first():
                admin = User(
                    username='admin',
                    password_hash=generate_password_hash('admin123'),
                    is_admin=True
                )
                db.session.add(admin)
                print("Admin user created!")
            
            # Create default decoy services if not exist
            from app import DecoyService
            if not DecoyService.query.first():
                services = [
                    DecoyService(name='HTTP Server', port=8080, service_type='http'),
                    DecoyService(name='SSH Server', port=2222, service_type='ssh'),
                    DecoyService(name='FTP Server', port=2121, service_type='ftp'),
                    DecoyService(name='MySQL Server', port=3306, service_type='mysql')
                ]
                db.session.bulk_save_objects(services)
                print("Default decoy services created!")
            
            db.session.commit()
            print("Database initialized successfully!")
            
        except Exception as e:
            print(f"Error initializing database: {e}")
            db.session.rollback()

if __name__ == '__main__':
    import sys
    
    print("Initializing AI Cyber Deception System Database...")
    
    # Check if SQLite mode is requested
    use_sqlite = '--sqlite' in sys.argv or os.getenv('DATABASE_URL', '').startswith('sqlite')
    
    if use_sqlite:
        print("Using SQLite database mode")
        os.environ['DATABASE_URL'] = 'sqlite:///honeypot.db'
    else:
        # Try to create SQL Server database (optional)
        create_sql_server_database()
    
    # Initialize the application tables
    init_app_db()
    
    print("\nDatabase setup complete!")
    print("You can now run the application with: python app.py")
    print("Login with: admin/admin123")
    print(f"Database: {os.getenv('DATABASE_URL', 'sqlite:///honeypot.db')}")
