"""Command line entry point."""

import argparse
from dataclasses import fields
from pathlib import Path

from .analysis import analyze
from .export import publish
from .models import Limits
from .readers import Budget, read_report


class Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(ascii(message)[1:-1])


def positive(text):
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("limit must be positive")
    return number


def main(argv=None):
    parser = Parser(description="Summarize Drupal security reports", allow_abbrev=False)
    parser.add_argument("--report", nargs=2, action="append", required=True,
                        metavar=("PROJECT", "FILE"), help="repeat for each input")
    parser.add_argument("--output", action="append", type=Path, help="create a new JSON file")
    for field in fields(Limits):
        parser.add_argument("--max-" + field.name.replace("_", "-"), dest=field.name,
                            type=positive, default=field.default,
                            help="positive limit (default %(default)s)")
    args = parser.parse_args(argv)
    if args.output and len(args.output) > 1:
        parser.error("--output may only be specified once")
    limits = Limits(**{f.name: getattr(args, f.name) for f in fields(Limits)})
    budget = Budget(limits)
    try:
        rows = []
        for project, filename in args.report:
            rows.extend(read_report(project, Path(filename), budget))
        result = analyze(rows)
        if args.output:
            publish(result, args.output[0], limits.output_bytes)
    except (ValueError, OSError) as error:
        parser.error(str(error))

    print(f"Findings: {result['total']} ({len(rows)} observations)")
    print(f"Occurrences: {result['occurrences']}")
    for level, count in result["summary"].items():
        print(f"  {level:10} {count}")


if __name__ == "__main__":
    main()
