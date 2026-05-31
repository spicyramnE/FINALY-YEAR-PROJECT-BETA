import click
from flask.cli import with_appcontext
from datetime import datetime, timedelta

@click.group()
def cli():
    """Management commands for the honeypot application."""
    pass

@cli.command()
@with_appcontext
def list_attacks():
    """List all attack logs in the database."""
    # Lazy import to avoid circular imports at module load time
    from app import AttackLog, db  # pylint: disable=import-error,cyclic-import

    attacks = AttackLog.query.order_by(AttackLog.timestamp.desc()).all()
    
    if not attacks:
        click.echo("No attacks logged yet.")
        return
    
    click.echo(f"Found {len(attacks)} attack(s):")
    click.echo("-" * 100)
    click.echo(f"{'Timestamp':<25} | {'Type':<15} | {'Source IP':<15} | {'Details'}")
    click.echo("-" * 100)
    
    for attack in attacks:
        click.echo(
            f"{attack.timestamp.strftime('%Y-%m-%d %H:%M:%S'):<25} | "
            f"{attack.attack_type:<15} | {attack.ip_address:<15} | "
            f"{(attack.payload or '')[:60]}"
        )

@cli.command()
@with_appcontext
def stats():
    """Show attack statistics."""
    from app import AttackLog, db  # pylint: disable=import-error,cyclic-import

    total = AttackLog.query.count()
    last_24h = AttackLog.query.filter(
        AttackLog.timestamp >= (datetime.utcnow() - timedelta(days=1))
    ).count()
    
    click.echo("Attack Statistics:")
    click.echo(f"Total attacks: {total}")
    click.echo(f"Last 24 hours: {last_24h}")
    
    # Show attack types distribution
    click.echo("\nAttack Types:")
    types = db.session.query(
        AttackLog.attack_type,
        db.func.count(AttackLog.id).label('count')
    ).group_by(AttackLog.attack_type).all()
    
    for attack_type, count in types:
        click.echo(f"  {attack_type}: {count}")

def init_app(app):
    """Register CLI commands with the application."""
    app.cli.add_command(cli)
