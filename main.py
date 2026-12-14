from pathlib import Path

import pandas as pd

from lookup import load_cache, lookup_ip
from analysis import analyse, summary, charts, report, hash_file

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG = BASE_DIR / "sample_logs.csv"


def main():
    cache = load_cache()
    data = None
    evidence_path = None
    hash_before = None

    while True:
        print("\n========== GEOINTEL ==========")
        print("1. Load log file")
        print("2. Look up a single IP address")
        print("3. View country and network summary")
        print("4. Generate charts and forensic report")
        print("5. Verify evidence integrity")
        print("0. Exit")

        choice = input("Enter your choice: ").strip()

        try:
            if choice == "1":
                entered_path = input(
                    f"Enter CSV path [{DEFAULT_LOG.name}]: "
                ).strip()

                candidate = Path(entered_path) if entered_path else DEFAULT_LOG
                if not candidate.is_absolute():
                    candidate = BASE_DIR / candidate

                if not candidate.is_file():
                    print("Error: The specified file does not exist.")
                    continue

                initial_hash = hash_file(candidate)
                result = analyse(candidate, cache)

                evidence_path = candidate
                hash_before = initial_hash
                data = result

                print("Events loaded successfully:", len(data))

            elif choice == "2":
                ip = input("Enter an IP address: ").strip()
                print(lookup_ip(ip, cache))

            elif choice in ("3", "4", "5"):
                if data is None:
                    print("Please load a log file first using option 1.")
                    continue

                if choice == "3":
                    summary(data)

                elif choice == "4":
                    charts(data)
                    report(data, evidence_path, hash_before)

                elif choice == "5":
                    hash_after = hash_file(evidence_path)
                    print("SHA-256 before:", hash_before)
                    print("SHA-256 after: ", hash_after)
                    print("Hashes match:", hash_before == hash_after)

            elif choice == "0":
                print("Exiting GeoIntel. Goodbye.")
                break

            else:
                print("Invalid choice. Please select a listed option.")

        except (OSError, ValueError, pd.errors.ParserError) as error:
            print("An error occurred:", error)
        except KeyboardInterrupt:
            print("\nProgram interrupted. Exiting.")
            break


if __name__ == "__main__":
    main()
