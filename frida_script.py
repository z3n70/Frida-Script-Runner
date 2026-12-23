"""Frida Script Runner CLI entrypoint."""
import argparse
import logging
import socket
import sys
from colorama import Fore

from fsr import app, socketio, state
from fsr.devices import get_device_type

sys.tracebacklimit = 0


def build_parser():
    parser = argparse.ArgumentParser(description="FSR Tool")
    parser.add_argument("-p", "--port", type=int, default=5000, help="Port to run the server on")
    parser.add_argument(
        "--host", default="127.0.0.1",
        help="Interface to bind (default 127.0.0.1; use 0.0.0.0 only behind a firewall or with FSR_TOKEN set)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Show the Frida output")
    return parser


def check_port(port):
    """Check if a port is available."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def find_available_port(start_port=5000, max_attempts=100):
    """Find an available port starting from start_port."""
    for port in range(start_port, start_port + max_attempts):
        if check_port(port):
            return port
    return None


def display_banner(parser):
    """Display the application banner with help information."""
    banner = Fore.GREEN + r"""
                       ^
                      _)\.-.
     .-.__,___,_.-=-. )\`  -`\_
 .-.__\__,__,__.-=-. `/  \     `\\
 {~,-~-,-~.-~,-,;;;;\ |   '--;`)/
  \-,~_-~_-,~-,(_(_(;\/   ,;/
   ",-.~_,-~,-~,)_)_)'.  ;;(
     `~-,_-~,-~(_(_(_(_\  `;\\
,          `"~~--,)_)_)_)\_   \\
|\              (_(_/_(_,   \  ;
\ '-.       _.--'  /_/_/_)   | |  FSR v2.0.0
'--.\    .'          /_/    | |
    ))  /       \      |   /.'
   //  /,        | __.'|  ||
  //   ||        /`    (  ||
 ||    ||      .'       \ \\
 ||    ||    .'_         \ \\
  \\   //   / _ `\         \ \\__
   \\'-'/(   _  `\,;        \ '--:,
    `"`  `"` `-,,;         `"`",,;
    """ + Fore.RESET

    print(banner)
    print(Fore.CYAN)
    parser.print_help()
    print(Fore.RESET)


def main():
    parser = build_parser()
    args = parser.parse_args()
    state.verbose = args.verbose

    display_banner(parser)
    try:
        port = args.port

        if not check_port(port):
            print(Fore.YELLOW + f"Port {port} is already in use!" + Fore.RESET)
            available_port = find_available_port(port if port != 5000 else 5001)
            if available_port:
                print(Fore.GREEN + f"Automatically using available port {available_port}" + Fore.RESET)
                port = available_port
            else:
                print(Fore.RED + "Could not find any available port. Please specify a different port using -p option." + Fore.RESET)
                sys.exit(1)

        print(Fore.GREEN + f"Please Access http://{args.host}:{port}" + Fore.RESET)
        print("Press CTRL+C to stop this program.")

        logging.getLogger("werkzeug").setLevel(logging.ERROR)
        socketio.run(
            app,
            port=port,
            debug=False if get_device_type() not in ["Windows", "Linux"] else False,
            allow_unsafe_werkzeug=True,
            host=args.host,
        )
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(Fore.RED + f"Error: {e}" + Fore.RESET)
    print(Fore.CYAN + "\nThanks For Using This Tools <3" + Fore.RESET)


if __name__ == "__main__":
    main()
