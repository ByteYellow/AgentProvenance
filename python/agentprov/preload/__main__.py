"""Print the AgentProvenance preload directory for PYTHONPATH."""
import argparse

from agentprov.preload import preload_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--print-path", action="store_true", help="Print absolute preload directory path")
    parser.parse_args()
    print(preload_dir())


if __name__ == "__main__":
    main()
