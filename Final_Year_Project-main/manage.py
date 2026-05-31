#!/usr/bin/env python
"""
Command-line utility for administrative tasks.
"""
import os
import sys

def main():
    os.environ.setdefault('FLASK_APP', 'app.py')
    try:
        from flask.cli import FlaskGroup
        from app import app, db
    except ImportError as e:
        raise ImportError(
            "Couldn't import Flask. Are you sure it's installed?"
        ) from e

    cli = FlaskGroup(app)
    
    # Add custom commands
    from cli.commands import cli as commands_cli
    cli.add_command(commands_cli)
    
    return cli()

if __name__ == '__main__':
    main()
