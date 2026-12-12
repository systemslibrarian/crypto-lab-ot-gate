"""Public constructor for one native OT Gate game."""

from labkit.game import OTGame, fixture_view


def create_game(mode="honest", **options):
    return OTGame(mode, **options)


__all__ = ["create_game", "fixture_view"]
