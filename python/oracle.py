"""The game of this kit: create_game() makes one fresh game, as the page does for every game.

run_game.py calls create_game() and keeps the game in its own process. Your
program only gets an oracle with one method, message.
"""

from labkit.game import MODES, GameError, OTGame, fixture_view

EXERCISES = MODES


def create_game(mode="honest", **options):
    """Create a fresh game: new fair choice bit, new receiver scalar and, in honest mode, a new sender scalar."""
    return OTGame(mode, **options)


__all__ = ["EXERCISES", "GameError", "OTGame", "create_game", "fixture_view"]
