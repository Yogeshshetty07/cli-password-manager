"""
PassFort — CLI Entrypoint
AES-256 Encrypted Password Vault
"""

import argparse
import sys
import os

from vault_manager import VaultManager
from password_utils import generate_password, evaluate_strength, audit_vault_passwords
from crypto_engine import AuthenticationError
from ui import (
    console,
    print_banner,
    print_success,
    print_error,
    print_warning,
    print_info,
    get_master_password,
    display_entry,
    display_entries_table,
    display_strength_meter,
    display_audit_report,
    copy_to_clipboard,
    show_interactive_menu,
    animated_operation,
)
from rich.prompt import Prompt, Confirm


# ═══════════════════════════════════════════════════════════════════════
#  Command Handlers
# ═══════════════════════════════════════════════════════════════════════

def cmd_init(vm: VaultManager) -> None:
    """Create a new vault."""
    if vm.vault_exists():
        print_warning("A vault already exists at this location.")
        if not Confirm.ask("[yellow]Do you want to view it instead?[/yellow]", default=True):
            return
        return

    console.print()
    console.rule("[bold bright_cyan]🆕 Create New Vault[/bold bright_cyan]")
    console.print()
    master_pw = get_master_password(confirm=True)

    with animated_operation("Creating encrypted vault..."):
        recovery_key = vm.create_vault(master_pw)

    console.print()
    print_success("Vault created successfully!")
    console.print()
    console.print(
        f"[bold bright_yellow]🚨 RECOVERY KEY: [on red] {recovery_key} [/on red][/bold bright_yellow]"
    )
    console.print(
        "[bold red]   ⚠ Save this key in a safe place. It cannot be recovered![/bold red]"
    )
    console.print()


def cmd_add(vm: VaultManager) -> None:
    """Add a new credential."""
    console.print()
    console.rule("[bold bright_green]➕ Add New Password[/bold bright_green]")
    console.print()

    title = Prompt.ask("[bright_cyan]Service / Title[/bright_cyan]")
    username = Prompt.ask("[bright_cyan]Username / Email[/bright_cyan]")

    # Password: generate or manual
    auto = Confirm.ask("[bright_cyan]Auto-generate a secure password?[/bright_cyan]", default=True)
    if auto:
        length = int(Prompt.ask("[bright_cyan]Password length[/bright_cyan]", default="16"))
        use_symbols = Confirm.ask("[bright_cyan]Include symbols?[/bright_cyan]", default=True)
        password = generate_password(length=length, symbols=use_symbols)
        console.print(f"\n[bright_green]  Generated:[/bright_green] [bold]{password}[/bold]\n")
    else:
        password = Prompt.ask("[bright_cyan]Password[/bright_cyan]", password=True)

    # Show strength
    strength = evaluate_strength(password)
    display_strength_meter(strength)
    console.print()

    url = Prompt.ask("[bright_cyan]URL[/bright_cyan]", default="")
    category = Prompt.ask("[bright_cyan]Category[/bright_cyan]", default="General")
    notes = Prompt.ask("[bright_cyan]Notes[/bright_cyan]", default="")

    with animated_operation("Encrypting and saving..."):
        entry = vm.add_entry(
            title=title,
            username=username,
            password=password,
            url=url,
            category=category,
            notes=notes,
        )

    console.print()
    print_success(f"Entry '{entry.title}' saved! (ID: {entry.id})")
    console.print()


def cmd_get(vm: VaultManager, identifier: str = None) -> None:
    """Retrieve a specific credential."""
    console.print()
    console.rule("[bold bright_cyan]🔍 Get Password[/bold bright_cyan]")
    console.print()

    if not identifier:
        identifier = Prompt.ask("[bright_cyan]Enter service name or ID[/bright_cyan]")

    entry = vm.get_entry(identifier)
    if not entry:
        print_error(f"No entry found for '{identifier}'.")
        return

    display_entry(entry, show_password=False)

    if Confirm.ask("[bright_cyan]Reveal password?[/bright_cyan]", default=False):
        console.print(f"\n  [bold bright_green]🔓 Password:[/bold bright_green] [bold]{entry.password}[/bold]\n")

    if Confirm.ask("[bright_cyan]Copy password to clipboard?[/bright_cyan]", default=True):
        copy_to_clipboard(entry.password)

    console.print()


def cmd_list(vm: VaultManager) -> None:
    """List all stored credentials."""
    console.print()
    console.rule("[bold bright_blue]📋 All Vault Entries[/bold bright_blue]")

    entries = vm.get_all_entries()
    display_entries_table(entries)


def cmd_search(vm: VaultManager, query: str = None) -> None:
    """Search credentials."""
    console.print()
    console.rule("[bold bright_magenta]🔎 Search Vault[/bold bright_magenta]")
    console.print()

    if not query:
        query = Prompt.ask("[bright_cyan]Search query[/bright_cyan]")

    results = vm.search_entries(query)
    if results:
        print_info(f"Found {len(results)} result(s) for '{query}':")
        display_entries_table(results)
    else:
        print_warning(f"No results for '{query}'.")
    console.print()


def cmd_edit(vm: VaultManager, identifier: str = None) -> None:
    """Edit an existing credential."""
    console.print()
    console.rule("[bold yellow]✏️ Edit Entry[/bold yellow]")
    console.print()

    if not identifier:
        identifier = Prompt.ask("[bright_cyan]Enter service name or ID to edit[/bright_cyan]")

    entry = vm.get_entry(identifier)
    if not entry:
        print_error(f"No entry found for '{identifier}'.")
        return

    display_entry(entry, show_password=False)
    console.print("[dim]  Press Enter to keep current value.[/dim]\n")

    new_title = Prompt.ask(f"[bright_cyan]Title[/bright_cyan]", default=entry.title)
    new_user = Prompt.ask(f"[bright_cyan]Username[/bright_cyan]", default=entry.username)

    regen = Confirm.ask("[bright_cyan]Regenerate password?[/bright_cyan]", default=False)
    if regen:
        length = int(Prompt.ask("[bright_cyan]Password length[/bright_cyan]", default="16"))
        new_pw = generate_password(length=length)
        console.print(f"\n[bright_green]  New password:[/bright_green] [bold]{new_pw}[/bold]\n")
        strength = evaluate_strength(new_pw)
        display_strength_meter(strength)
    else:
        new_pw = None  # keep existing

    new_url = Prompt.ask(f"[bright_cyan]URL[/bright_cyan]", default=entry.url)
    new_cat = Prompt.ask(f"[bright_cyan]Category[/bright_cyan]", default=entry.category)
    new_notes = Prompt.ask(f"[bright_cyan]Notes[/bright_cyan]", default=entry.notes)

    kwargs = {
        "title": new_title,
        "username": new_user,
        "url": new_url,
        "category": new_cat,
        "notes": new_notes,
    }
    if new_pw:
        kwargs["password"] = new_pw

    with animated_operation("Saving changes..."):
        updated = vm.update_entry(identifier, **kwargs)

    if updated:
        print_success(f"Entry '{updated.title}' updated!")
    else:
        print_error("Update failed.")
    console.print()


def cmd_delete(vm: VaultManager, identifier: str = None) -> None:
    """Delete a credential."""
    console.print()
    console.rule("[bold bright_red]🗑️ Delete Entry[/bold bright_red]")
    console.print()

    if not identifier:
        identifier = Prompt.ask("[bright_cyan]Enter service name or ID to delete[/bright_cyan]")

    entry = vm.get_entry(identifier)
    if not entry:
        print_error(f"No entry found for '{identifier}'.")
        return

    display_entry(entry, show_password=False)

    if Confirm.ask("[bold red]Are you sure you want to delete this entry?[/bold red]", default=False):
        with animated_operation("Deleting entry..."):
            success = vm.delete_entry(identifier)
        if success:
            print_success(f"Entry '{entry.title}' deleted.")
        else:
            print_error("Delete failed.")
    else:
        print_info("Deletion cancelled.")
    console.print()


def cmd_generate(vm: VaultManager = None) -> None:
    """Standalone password generator."""
    console.print()
    console.rule("[bold bright_green]🎲 Password Generator[/bold bright_green]")
    console.print()

    mode = Confirm.ask("[bright_cyan]Generate a passphrase instead of random password?[/bright_cyan]", default=False)

    if mode:
        word_count = int(Prompt.ask("[bright_cyan]Number of words[/bright_cyan]", default="4"))
        password = generate_password(passphrase_mode=True, word_count=word_count)
    else:
        length = int(Prompt.ask("[bright_cyan]Password length[/bright_cyan]", default="16"))
        use_upper = Confirm.ask("[bright_cyan]Include uppercase?[/bright_cyan]", default=True)
        use_digits = Confirm.ask("[bright_cyan]Include digits?[/bright_cyan]", default=True)
        use_symbols = Confirm.ask("[bright_cyan]Include symbols?[/bright_cyan]", default=True)
        no_ambiguous = Confirm.ask("[bright_cyan]Exclude ambiguous characters (O/0/l/1)?[/bright_cyan]", default=False)
        password = generate_password(
            length=length,
            uppercase=use_upper,
            digits=use_digits,
            symbols=use_symbols,
            exclude_ambiguous=no_ambiguous,
        )

    console.print(f"\n  [bold bright_white]🔑 Generated Password:[/bold bright_white] [bold bright_green]{password}[/bold bright_green]\n")

    strength = evaluate_strength(password)
    display_strength_meter(strength)
    console.print()

    if Confirm.ask("[bright_cyan]Copy to clipboard?[/bright_cyan]", default=True):
        copy_to_clipboard(password)
    console.print()


def cmd_audit(vm: VaultManager) -> None:
    """Run vault security audit."""
    console.print()
    console.rule("[bold bright_yellow]🔍 Security Audit[/bold bright_yellow]")
    console.print()

    entries = vm.get_all_entries()
    if not entries:
        print_info("Vault is empty — nothing to audit.")
        return

    entry_dicts = [e.to_dict() for e in entries]
    with animated_operation("Analyzing vault security..."):
        report = audit_vault_passwords(entry_dicts)

    display_audit_report(report)
    console.print()


def cmd_export(vm: VaultManager) -> None:
    """Export vault to a file."""
    console.print()
    console.rule("[bold bright_cyan]📤 Export Vault[/bold bright_cyan]")
    console.print()

    default_path = os.path.join(os.getcwd(), "vault_backup.enc")
    export_path = Prompt.ask("[bright_cyan]Export file path[/bright_cyan]", default=default_path)

    with animated_operation("Exporting vault..."):
        vm.export_vault(export_path)

    print_success(f"Vault exported to: {export_path}")
    console.print()


def cmd_import(vm: VaultManager) -> None:
    """Import entries from another vault."""
    console.print()
    console.rule("[bold bright_blue]📥 Import Vault[/bold bright_blue]")
    console.print()

    import_path = Prompt.ask("[bright_cyan]Path to vault file to import[/bright_cyan]")
    if not os.path.isfile(import_path):
        print_error(f"File not found: {import_path}")
        return

    import_pw = get_master_password(confirm=False)

    try:
        with animated_operation("Importing entries..."):
            count = vm.import_vault(import_path, import_pw)
        print_success(f"Imported {count} new entry(ies)!")
    except AuthenticationError:
        print_error("Wrong password for the import vault.")
    console.print()


# ═══════════════════════════════════════════════════════════════════════
#  Interactive Mode
# ═══════════════════════════════════════════════════════════════════════

COMMAND_MAP = {
    "add": cmd_add,
    "get": cmd_get,
    "list": cmd_list,
    "search": cmd_search,
    "edit": cmd_edit,
    "delete": cmd_delete,
    "generate": cmd_generate,
    "audit": cmd_audit,
    "export": cmd_export,
    "import": cmd_import,
}


def cmd_unlock_and_run(vm: VaultManager) -> None:
    """Unlock vault and enter interactive menu loop."""
    master_pw = get_master_password()
    console.print()

    with animated_operation("Decrypting vault..."):
        vm.unlock(master_pw)

    print_success("Vault unlocked!")
    console.print()

    try:
        while True:
            choice = show_interactive_menu()

            if choice == "exit":
                vm.lock()
                print_info("Vault locked. Goodbye! 👋")
                break

            handler = COMMAND_MAP.get(choice)
            if handler:
                try:
                    handler(vm)
                except Exception as e:
                    print_error(f"Error: {e}")
            else:
                print_warning(f"Unknown command: '{choice}'")
    except KeyboardInterrupt:
        vm.lock()
        console.print()
        print_info("Vault locked. Session ended. 👋")


# ═══════════════════════════════════════════════════════════════════════
#  CLI Entrypoint
# ═══════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        prog="passfort",
        description="PassFort — AES-256 Encrypted Password Vault",
    )
    parser.add_argument(
        "--vault-path",
        type=str,
        default=None,
        help="Custom vault file path (default: ~/.pyvault/vault.enc)",
    )

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("init", help="Create a new vault")
    subparsers.add_parser("open", help="Open vault in interactive mode")
    subparsers.add_parser("add", help="Add a new password")

    p_get = subparsers.add_parser("get", help="Retrieve a password")
    p_get.add_argument("service", nargs="?", default=None)

    subparsers.add_parser("list", help="List all passwords")

    p_search = subparsers.add_parser("search", help="Search passwords")
    p_search.add_argument("query", nargs="?", default=None)

    p_edit = subparsers.add_parser("edit", help="Edit a password")
    p_edit.add_argument("service", nargs="?", default=None)

    p_del = subparsers.add_parser("delete", help="Delete a password")
    p_del.add_argument("service", nargs="?", default=None)

    subparsers.add_parser("generate", help="Generate a password")
    subparsers.add_parser("audit", help="Run security audit")

    p_export = subparsers.add_parser("export", help="Export vault")
    p_import = subparsers.add_parser("import", help="Import vault")

    args = parser.parse_args()
    vm = VaultManager(vault_path=args.vault_path)

    try:
        # ── No subcommand → interactive mode ──
        if args.command is None:
            print_banner()

            if not vm.vault_exists():
                print_info("No vault found. Let's create one!")
                console.print()
                cmd_init(vm)
                if vm.is_unlocked:
                    # Already unlocked after init — enter menu loop
                    try:
                        while True:
                            choice = show_interactive_menu()
                            if choice == "exit":
                                vm.lock()
                                print_info("Vault locked. Goodbye! 👋")
                                break
                            handler = COMMAND_MAP.get(choice)
                            if handler:
                                try:
                                    handler(vm)
                                except Exception as e:
                                    print_error(f"Error: {e}")
                            else:
                                print_warning(f"Unknown command: '{choice}'")
                    except KeyboardInterrupt:
                        vm.lock()
                        console.print()
                        print_info("Vault locked. Session ended. 👋")
            else:
                cmd_unlock_and_run(vm)
            return

        # ── Explicit subcommands ──
        if args.command == "init":
            print_banner()
            cmd_init(vm)

        elif args.command == "generate":
            print_banner()
            cmd_generate()

        elif args.command == "open":
            print_banner()
            cmd_unlock_and_run(vm)

        else:
            # Commands that require vault unlock
            print_banner()
            master_pw = get_master_password()
            with animated_operation("Decrypting vault..."):
                vm.unlock(master_pw)
            print_success("Vault unlocked!")
            console.print()

            if args.command == "add":
                cmd_add(vm)
            elif args.command == "get":
                cmd_get(vm, getattr(args, "service", None))
            elif args.command == "list":
                cmd_list(vm)
            elif args.command == "search":
                cmd_search(vm, getattr(args, "query", None))
            elif args.command == "edit":
                cmd_edit(vm, getattr(args, "service", None))
            elif args.command == "delete":
                cmd_delete(vm, getattr(args, "service", None))
            elif args.command == "audit":
                cmd_audit(vm)
            elif args.command == "export":
                cmd_export(vm)
            elif args.command == "import":
                cmd_import(vm)

            vm.lock()

    except AuthenticationError:
        print_error("Invalid master password. Access denied.")
        sys.exit(1)
    except FileNotFoundError as e:
        print_error(str(e))
        sys.exit(1)
    except KeyboardInterrupt:
        console.print()
        print_info("Session ended. Goodbye! 👋")
        sys.exit(0)


if __name__ == "__main__":
    main()
