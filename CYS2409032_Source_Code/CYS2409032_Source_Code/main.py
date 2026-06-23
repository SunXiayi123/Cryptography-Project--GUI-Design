import sys
import os


# main file
# start point of this project
# normal run opens GUI
# --test runs fixed vectors

# project root path
# helps Python find gui, core, tests
_ROOT = os.path.dirname(os.path.abspath(__file__))

# add root path if missing
# no add again if already there
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


def _launch_gui():
    # open GUI
    # real window code is in gui/app.py
    from gui.app import run

    # start Tkinter app
    run()


def _run_vectors():
    # run checking outputs
    # these values are for report table
    from tests.test_vectors import run_grain_vectors, run_key_wrap_vector

    # Grain vectors first
    run_grain_vectors()

    # key wrap vector after
    run_key_wrap_vector()


# only run this part when main.py is started directly
if __name__ == "__main__":
    # read command line option
    import argparse

    # small parser
    # only one option is needed here
    parser = argparse.ArgumentParser(
        description="CYS201 Grain secure storage system"
    )

    # --test means no GUI
    # just print test vector results
    parser.add_argument(
        "--test",
        action="store_true",
        help="Run test vectors only"
    )

    # get user input from terminal
    args = parser.parse_args()

    # test mode
    if args.test:
        _run_vectors()

    # normal mode
    else:
        _launch_gui()