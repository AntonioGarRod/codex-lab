"""Command line entry point."""

import argparse
import errno
from dataclasses import fields
from pathlib import Path

from .analysis import analyze
from .export import PublishedCleanupError, publish
from .models import Limits
from .readers import Budget, read_report


DIAGNOSTIC_BYTES = 1024


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse embeds raw arguments in several of its error messages.
        self.fail("invalid arguments (use --help)")

    def fail(self, message):
        text = ascii(message[:DIAGNOSTIC_BYTES])[1:-1]
        self.exit(2, "error: " + text[:DIAGNOSTIC_BYTES - 8] + "\n")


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
        parser.fail("--output may only be specified once")
    limits = Limits(**{f.name: getattr(args, f.name) for f in fields(Limits)})
    budget = Budget(limits)
    stage = "input"
    try:
        rows = []
        for index, (project, filename) in enumerate(args.report, 1):
            stage = f"report {index}"
            rows.extend(read_report(project, Path(filename), budget))
        stage = "analysis"
        result = analyze(rows, include_findings=bool(args.output))
        if args.output:
            stage = "destination not published"
            publish(result, args.output[0], limits.output_bytes)
    except PublishedCleanupError as error:
        parser.fail(str(error))
    except OSError as error:
        parser.fail(f"{stage}: {errno.errorcode.get(error.errno, 'file error')}")
    except ValueError as error:
        parser.fail(f"{stage}: {error}")
    except MemoryError:
        parser.fail("insufficient memory, destination not published")

    print(f"Findings: {result['total']} ({len(rows)} observations)")
    print(f"Occurrences: {result['occurrences']}")
    for level, count in result["summary"].items():
        print(f"  {level:10} {count}")
    quality = result["severity_quality"]
    print("Severity quality: " + " ".join(f"{key}={n}" for key, n in quality.items()))
    if budget.abandoned or budget.licenses or budget.secret_descriptors:
        print(f"Outside vulnerability totals and export: abandoned={budget.abandoned} "
              f"licenses={budget.licenses} secret_descriptors={budget.secret_descriptors}")


if __name__ == "__main__":
    main()
