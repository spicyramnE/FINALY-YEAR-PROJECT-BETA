-- SQL Server Schema for AI Cyber Deception System

-- Create database if it doesn't exist
IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = 'CyberDeceptionDB')
BEGIN
    CREATE DATABASE CyberDeceptionDB;
END
GO

USE CyberDeceptionDB;
GO

-- Users table
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='users' AND xtype='U')
BEGIN
    CREATE TABLE users (
        id INT IDENTITY(1,1) PRIMARY KEY,
        username NVARCHAR(80) UNIQUE NOT NULL,
        password_hash NVARCHAR(120) NOT NULL,
        is_admin BIT DEFAULT 0,
        created_at DATETIME DEFAULT GETDATE()
    );
END
GO

-- Attack logs table
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='attack_logs' AND xtype='U')
BEGIN
    CREATE TABLE attack_logs (
        id INT IDENTITY(1,1) PRIMARY KEY,
        ip_address NVARCHAR(50) NOT NULL,
        port INT NOT NULL,
        attack_type NVARCHAR(100) NOT NULL,
        timestamp DATETIME DEFAULT GETDATE(),
        payload NVARCHAR(MAX),
        severity NVARCHAR(20) DEFAULT 'low',
        is_blocked BIT DEFAULT 0,
        processed BIT DEFAULT 0
    );
END
GO

-- Decoy services table
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='decoy_services' AND xtype='U')
BEGIN
    CREATE TABLE decoy_services (
        id INT IDENTITY(1,1) PRIMARY KEY,
        name NVARCHAR(100) NOT NULL,
        port INT UNIQUE NOT NULL,
        service_type NVARCHAR(50) NOT NULL,
        is_active BIT DEFAULT 1,
        last_rotated DATETIME DEFAULT GETDATE()
    );
END
GO

-- Blocked IPs table
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='blocked_ips' AND xtype='U')
BEGIN
    CREATE TABLE blocked_ips (
        id INT IDENTITY(1,1) PRIMARY KEY,
        ip_address NVARCHAR(50) UNIQUE NOT NULL,
        reason NVARCHAR(200),
        blocked_at DATETIME DEFAULT GETDATE(),
        blocked_by NVARCHAR(50)
    );
END
GO

-- Create indexes for performance
IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_attack_logs_timestamp')
BEGIN
    CREATE INDEX IX_attack_logs_timestamp ON attack_logs(timestamp);
END
GO

IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_attack_logs_ip_address')
BEGIN
    CREATE INDEX IX_attack_logs_ip_address ON attack_logs(ip_address);
END
GO

IF NOT EXISTS (SELECT * FROM sys.indexes WHERE name = 'IX_attack_logs_severity')
BEGIN
    CREATE INDEX IX_attack_logs_severity ON attack_logs(severity);
END
GO

-- Insert default admin user
IF NOT EXISTS (SELECT * FROM users WHERE username = 'admin')
BEGIN
    INSERT INTO users (username, password_hash, is_admin)
    VALUES ('admin', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj/RK.s5uO9G', 1); -- password: admin123
END
GO

-- Insert default decoy services
IF NOT EXISTS (SELECT * FROM decoy_services WHERE id = 1)
BEGIN
    INSERT INTO decoy_services (name, port, service_type, is_active)
    VALUES 
        ('HTTP Server', 8080, 'http', 1),
        ('SSH Server', 2222, 'ssh', 1),
        ('FTP Server', 2121, 'ftp', 1),
        ('MySQL Server', 3306, 'mysql', 1);
END
GO
