
from colorama import Fore, Style, init
import datetime

init(autoreset=True)

class Logger:
    @staticmethod
    def info(message):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{Fore.GREEN}[*] [{timestamp}] {message}{Style.RESET_ALL}")

    @staticmethod
    def warning(message):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{Fore.YELLOW}[!] [{timestamp}] {message}{Style.RESET_ALL}")

    @staticmethod
    def alert(message):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{Fore.RED}{Style.BRIGHT}[XXX] [{timestamp}] ALERT: {message}{Style.RESET_ALL}")

    @staticmethod
    def error(message):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{Fore.MAGENTA}[-] [{timestamp}] ERROR: {message}{Style.RESET_ALL}")
