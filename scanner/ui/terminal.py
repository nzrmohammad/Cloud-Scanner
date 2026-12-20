import os
import sys
from contextlib import contextmanager
from typing import Any, Callable, Generator, Optional

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError, ValueError):
        pass
    try:
        import ctypes

        _kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        _stdout_handle = _kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        _mode = ctypes.c_ulong()
        if _kernel32.GetConsoleMode(_stdout_handle, ctypes.byref(_mode)):
            _kernel32.SetConsoleMode(_stdout_handle, _mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except (AttributeError, OSError):
        pass

from scanner.constants import APP_CHANNEL, APP_HEADER, APP_NAME, APP_VERSION
from scanner.models import NavigationBack, ScanResult

try:
    from rich import box
    from rich.align import Align
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
    )
    from rich.prompt import Confirm, IntPrompt, Prompt
    from rich.text import Text

    console = Console()
    RICH = True
except ImportError:
    box = None  # type: ignore
    Align = None  # type: ignore
    Console = None  # type: ignore
    Panel = None  # type: ignore
    Confirm = None  # type: ignore
    IntPrompt = None  # type: ignore
    Prompt = None  # type: ignore
    Text = None  # type: ignore
    BarColumn = None  # type: ignore
    Progress = None  # type: ignore
    SpinnerColumn = None  # type: ignore
    TextColumn = None  # type: ignore
    TimeElapsedColumn = None  # type: ignore
    console = None  # type: ignore
    RICH = False

BACK_WORDS = {"b", "back", "q", "quit", "exit", "0"}


def is_back_value(value: str) -> bool:
    return value.strip().lower() in BACK_WORDS


def cprint(text: str = "", style: Optional[str] = None) -> None:
    if RICH and console is not None:
        console.print(text, style=style)
    else:
        print(text)


@contextmanager
def tui_screen() -> Generator[None, None, None]:
    """Run the interactive TUI in the normal scrollable console buffer.

    Avoids the terminal alternate screen buffer so mouse-wheel / scrollbar
    scrolling always works for tall result tables and scan logs, while ensuring
    cursor visibility is cleanly restored on exit, error, or Ctrl+C.
    """
    try:
        yield
    finally:
        if RICH and console is not None and getattr(console, "is_terminal", False):
            try:
                console.show_cursor(True)
            except (AttributeError, OSError):
                pass
        else:
            real_stdout = getattr(sys, "__stdout__", None) or sys.stdout
            if real_stdout is not None and real_stdout.isatty():
                try:
                    real_stdout.write("\033[?25h")
                    real_stdout.flush()
                except (AttributeError, OSError):
                    pass


def _win32_clear_console_buffer() -> bool:
    """Clear the entire Windows console screen buffer via Win32 API (no subshell)."""
    try:
        import ctypes
        from ctypes import wintypes

        class _COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        class _SMALL_RECT(ctypes.Structure):
            _fields_ = [
                ("Left", ctypes.c_short),
                ("Top", ctypes.c_short),
                ("Right", ctypes.c_short),
                ("Bottom", ctypes.c_short),
            ]

        class _CONSOLE_SCREEN_BUFFER_INFO(ctypes.Structure):
            _fields_ = [
                ("dwSize", _COORD),
                ("dwCursorPosition", _COORD),
                ("wAttributes", wintypes.WORD),
                ("srWindow", _SMALL_RECT),
                ("dwMaximumWindowSize", _COORD),
            ]

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)
        csbi = _CONSOLE_SCREEN_BUFFER_INFO()
        if not kernel32.GetConsoleScreenBufferInfo(handle, ctypes.byref(csbi)):
            return False
        total_cells = csbi.dwSize.X * csbi.dwSize.Y
        origin = _COORD(0, 0)
        written = wintypes.DWORD()
        kernel32.FillConsoleOutputCharacterW(handle, " ", total_cells, origin, ctypes.byref(written))
        kernel32.FillConsoleOutputAttribute(handle, csbi.wAttributes, total_cells, origin, ctypes.byref(written))
        kernel32.SetConsoleCursorPosition(handle, origin)
        return True
    except (AttributeError, OSError, ValueError):
        return False


def clear_screen() -> None:
    """Reliably clear the entire terminal viewport and scrollback without sub-shells."""
    try:
        sys.stdout.flush()
    except (AttributeError, OSError):
        pass
    if os.name == "nt" and (not RICH or console is None or getattr(console, "legacy_windows", False)):
        if _win32_clear_console_buffer():
            return
    real_stdout = getattr(sys, "__stdout__", None)
    tty_out = sys.stdout if sys.stdout.isatty() else (
        real_stdout
        if real_stdout is not None
        and real_stdout.isatty()
        and hasattr(sys.stdout, "rich_proxied_file")
        else None
    )
    if tty_out is not None:
        try:
            tty_out.write("\033[2J\033[3J\033[H")
            tty_out.flush()
            return
        except (AttributeError, OSError):
            pass
    if RICH and console is not None and getattr(console, "is_terminal", False):
        try:
            console.clear()
            return
        except (AttributeError, OSError):
            pass
    print("\n" * 4, end="")


def make_fixed_header_panel(compact: bool = True, show_controls: bool = False) -> Any:
    """Create renderable boxed header Panel."""
    if not (RICH and Panel is not None):
        return None
    content = Text()
    content.append(APP_NAME, style="bold cyan")
    content.append(f" {APP_VERSION}", style="bold magenta")
    content.append("  |  Telegram: ", style="dim white")
    content.append(APP_CHANNEL, style="bold green")
    if not compact:
        content.append("\nClean-IP Scanner for VLESS + Xray", style="white")
    if show_controls:
        content.append("\n\nUp/Down move   Space toggle   Enter confirm   Numbers still work", style="dim")
    return Panel(content, border_style="cyan", box=box.ROUNDED, expand=False)


def render_fixed_header(compact: bool = True, show_controls: bool = False) -> None:
    """Render the fixed boxed header for post-login TUI screens."""
    panel = make_fixed_header_panel(compact=compact, show_controls=show_controls)
    if panel is not None and console is not None:
        console.print(panel)
        console.print()
    else:
        print(f"==== {APP_HEADER} ====")
        if show_controls:
            print("Up/Down move   Space toggle   Enter confirm   Numbers still work")
        print()



def show_banner(clear: bool = True) -> None:
    if clear:
        clear_screen()
    if RICH and console is not None:
        logo = Text()
        logo.append("\n  ██████╗ ██╗  ██╗██╗  ██╗      ██████╗███████╗███████╗\n", style="bold cyan")
        logo.append("  ██╔══██╗██║ ██╔╝██║  ██║     ██╔════╝██╔════╝██╔════╝\n", style="bold cyan")
        logo.append("  ██████╔╝█████╔╝ ███████║     ██║     █████╗  ███████╗\n", style="bold cyan")
        logo.append("  ██╔══██╗██╔═██╗ ██╔══██║     ██║     ██╔══╝  ╚════██║\n", style="bold cyan")
        logo.append("  ██║  ██║██║  ██╗██║  ██║     ╚██████╗██║     ███████║\n", style="bold cyan")
        logo.append("  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝      ╚═════╝╚═╝     ╚══════╝\n", style="bold cyan")
        subtitle = Text("Cloudflare Clean-IP Scanner for VLESS + Xray Core", style="white")
        version = Text(f"{APP_HEADER}", style="bold magenta")
        console.print(Panel(Align.center(logo + Text("\n") + version + Text("\n") + subtitle), border_style="cyan", box=box.ROUNDED, expand=False))
    else:
        print(f"==== {APP_HEADER} - Cloudflare Clean-IP Scanner ====")


def render_stage(title: str, subtitle: str = "", border_style: str = "cyan", clear: bool = True) -> None:
    """Render the current TUI stage box. If clear is True, clears the screen first."""
    if clear:
        clear_screen()
        render_fixed_header(compact=True, show_controls=False)
    if RICH and console is not None:
        content = f"[bold]{title}[/bold]"
        if subtitle:
            content += f"\n[dim]{subtitle}[/dim]"
        console.print(Panel(content, border_style=border_style, box=box.ROUNDED, expand=False))
    else:
        print(title)
        if subtitle:
            print(subtitle)
        print()


def pause(message: str = "Press Enter to continue") -> None:
    try:
        if RICH and Prompt is not None:
            Prompt.ask(f"[dim]{message}[/dim]", default="", show_default=False)
        else:
            input(message)
    except KeyboardInterrupt:
        raise
    except EOFError:
        pass


def prompt_str(message: str, default: Optional[str] = None, password: bool = False) -> str:
    try:
        if RICH and Prompt is not None:
            show_def = bool(default)
            res = Prompt.ask(message, default=default, show_default=show_def, password=password)
            return (res or "").strip()
        suffix = f" [{default}]" if default else ""
        val = input(f"{message}{suffix}: ").strip()
        return val or (default or "")
    except EOFError:
        return default or ""


def prompt_int(message: str, default: int, min_value: int = 1, max_value: Optional[int] = None) -> int:
    return prompt_int_nav(message, default=default, min_value=min_value, max_value=max_value, allow_back=False)


def prompt_confirm(message: str, default: bool = True) -> bool:
    try:
        if RICH and Confirm is not None:
            return Confirm.ask(message, default=default)
        raw = input(f"{message} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
        if not raw:
            return default
        return raw in {"y", "yes", "1", "true"}
    except EOFError:
        return default


def prompt_str_nav(message: str, default: Optional[str] = None, password: bool = False, allow_back: bool = True) -> str:
    """Prompt for text and allow b/back to navigate to the previous TUI stage."""
    try:
        if RICH and Prompt is not None:
            show_def = bool(default)
            res = Prompt.ask(message, default=default, show_default=show_def, password=password)
            raw = (res or "").strip()
        else:
            suffix = f" [{default}]" if default else ""
            raw = input(f"{message}{suffix}: ").strip() or (default or "")
    except EOFError:
        if allow_back:
            raise NavigationBack from None
        return default or ""
    if allow_back and is_back_value(raw):
        raise NavigationBack
    return raw


def prompt_int_nav(message: str, default: int, min_value: int = 1, max_value: Optional[int] = None, allow_back: bool = True) -> int:
    """Integer prompt that supports b/back in both Rich and plain terminals."""
    while True:
        try:
            label = message + (" [dim](b=back)[/dim]" if RICH and allow_back else "")
            if RICH and Prompt is not None:
                raw = Prompt.ask(label, default=str(default))
            else:
                raw = input(f"{message} [{default}]" + (" / b=back" if allow_back else "") + ": ").strip() or str(default)
            if allow_back and is_back_value(raw):
                raise NavigationBack
            value = int(str(raw).strip())
            if value < min_value or (max_value is not None and value > max_value):
                raise ValueError
            return value
        except NavigationBack:
            raise
        except EOFError:
            if allow_back:
                raise NavigationBack from None
            raise
        except Exception:
            cprint(f"Please enter a number between {min_value} and {max_value or 'unlimited'}, or type b to go back.", "yellow")


def prompt_confirm_nav(message: str, default: bool = True, allow_back: bool = True) -> bool:
    """Yes/no prompt that supports b/back. Returns True/False, raises NavigationBack on back."""
    while True:
        try:
            if RICH and Prompt is not None:
                suffix = "Y/n" if default else "y/N"
                raw = Prompt.ask(f"{message} [dim]({suffix}, b=back)[/dim]", default="y" if default else "n")
            else:
                raw = input(f"{message} [{'Y/n' if default else 'y/N'} / b=back]: ").strip().lower()
                if not raw:
                    raw = "y" if default else "n"
            raw = str(raw).strip().lower()
            if raw in {"y", "yes", "1", "true"}:
                return True
            if raw in {"n", "no", "0", "false"}:
                return False
            if allow_back and is_back_value(raw):
                raise NavigationBack
            cprint("Please answer y/n, or type b to go back.", "yellow")
        except EOFError:
            if allow_back:
                raise NavigationBack from None
            return default


def prompt_continue_nav(message: str = "Press Enter to continue", allow_back: bool = True) -> None:
    """Enter continues; b/back returns to the previous step."""
    try:
        if RICH and Prompt is not None:
            label = message + (" [dim](b=back)[/dim]" if allow_back else "")
            raw = Prompt.ask(label, default="", show_default=False)
        else:
            raw = input(message + (" / b=back" if allow_back else "") + ": ").strip()
    except EOFError:
        if allow_back:
            raise NavigationBack from None
        return
    if allow_back and is_back_value(str(raw)):
        raise NavigationBack


@contextmanager
def progress_reporter(stage_title: str, total: int, mode: str = "latency") -> Generator[Callable[[ScanResult, int, int], None], None, None]:
    """Context manager yielding a decoupled progress callback for engine routines."""
    if RICH and console is not None and Progress is not None and total > 0:
        progress = Progress(
            SpinnerColumn("line", style="bold cyan"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console,
            refresh_per_second=10,
        )
        with progress:
            task = progress.add_task(stage_title, total=total)

            def _rich_cb(r: ScanResult, completed: int, total_items: int) -> None:
                lat_txt = f"{r.latency_ms:.1f} ms" if r.latency_ms is not None else "-"
                if mode == "latency":
                    if r.ok:
                        console.print(f"[green]OK[/green]  {r.endpoint:<45} [bold]{lat_txt}[/bold]  HTTP {r.status_code or '-'}")
                elif mode == "speed":
                    down_str = f"DL {r.speed_mbps:.2f} Mbps" if r.speed_mbps is not None else "DL -"
                    up_str = f"UP {r.upload_mbps:.2f} Mbps" if r.upload_mbps is not None else "UP -"
                    if r.speed_mbps is not None or r.upload_mbps is not None:
                        console.print(f"[bright_green]SPD[/bright_green] {r.endpoint:<38} [bold]{down_str}[/bold] | [bold cyan]{up_str}[/bold cyan]")
                    else:
                        err = r.speed_error or r.upload_error or "failed"
                        console.print(f"[yellow]SPD-FAIL[/yellow] {r.endpoint:<38} {err}")
                elif mode == "recheck":
                    if r.ok and (r.packet_loss is None or r.packet_loss < 100.0):
                        loss_txt = f" loss {r.packet_loss:.0f}%" if r.packet_loss is not None else ""
                        jit_txt = f" jit {r.jitter_ms:.1f}ms" if r.jitter_ms is not None else ""
                        console.print(f"[bright_green]RE-OK[/bright_green] {r.endpoint:<38} [bold]{lat_txt} med[/bold]{jit_txt}{loss_txt}  pass {r.recheck_passed}/{r.recheck_total}")
                    else:
                        console.print(f"[red]DROP[/red]  {r.endpoint:<38} {r.error}")
                elif mode == "upload_check":
                    up_s = f"{r.strict_upload_mbps:.2f} Mbps" if r.strict_upload_mbps is not None else "-"
                    sent_s = f"{r.strict_upload_bytes / 1_000_000:.1f}MB"
                    ratio_s = f" ({r.strict_upload_ratio * 100:.0f}%)" if r.strict_upload_ratio is not None else ""
                    if r.strict_upload_ok is True:
                        console.print(f"[bright_green]UP-OK[/bright_green]   {r.endpoint:<36} [bold]{up_s}{ratio_s}[/bold]  sent {sent_s}")
                    elif r.strict_upload_ok is False:
                        console.print(f"[red]UP-FAIL[/red] {r.endpoint:<36} [dim]{r.strict_upload_error or up_s}[/dim]")
                    else:
                        console.print(f"[yellow]UP-SKIP[/yellow] {r.endpoint:<36} [dim]{r.strict_upload_error or 'indeterminate'}[/dim]")
                elif mode == "longevity":
                    loss_s = f" loss {r.longevity_loss:.0f}%" if r.longevity_loss is not None else ""
                    if r.sustained is True:
                        console.print(f"[bright_green]SUSTAIN[/bright_green] {r.endpoint:<38} [bold]connection held steady[/bold]{loss_s}")
                    elif r.sustained is False:
                        console.print(f"[yellow]DROP[/yellow]    {r.endpoint:<38} [dim]DPI dropped/throttled connection{loss_s}[/dim]")
                    else:
                        console.print(f"[red]ERROR[/red]   {r.endpoint:<38} [dim]{r.error or 'aborted/untested'}[/dim]")
                progress.advance(task)

            yield _rich_cb
    else:
        def _fallback_cb(r: ScanResult, completed: int, total_items: int) -> None:
            lat_txt = f"{r.latency_ms:.1f} ms" if r.latency_ms is not None else "-"
            if mode == "latency" and r.ok:
                print(f"OK {r.endpoint:<45} {lat_txt} HTTP {r.status_code or '-'}")
            elif mode == "speed":
                down_str = f"DL {r.speed_mbps:.2f} Mbps" if r.speed_mbps is not None else "DL -"
                print(f"SPD {r.endpoint:<45} {down_str}")
            elif mode == "recheck" and r.ok:
                print(f"RE-OK {r.endpoint:<45} {lat_txt}")
            elif mode == "upload_check":
                up_s = f"{r.strict_upload_mbps:.2f} Mbps" if r.strict_upload_mbps is not None else "-"
                status = "UP-OK" if r.strict_upload_ok is True else ("UP-FAIL" if r.strict_upload_ok is False else "UP-SKIP")
                print(f"{status} {r.endpoint:<40} {up_s} {r.strict_upload_error}".rstrip())
            elif mode == "longevity":
                if r.sustained is True:
                    status = "SUSTAIN"
                elif r.sustained is False:
                    status = "DROP"
                else:
                    status = "ERR"
                print(f"{status} {r.endpoint:<45}")
            print(f"{stage_title} progress: {completed}/{total_items}", end="\r")

        yield _fallback_cb
        print()


@contextmanager
def tcp_prefilter_reporter(total: int) -> Generator[Callable[[int, int, int], None], None, None]:
    """Context manager yielding a decoupled progress callback for TCP Pre-filter."""
    if RICH and console is not None and Progress is not None and total > 0:
        progress = Progress(
            SpinnerColumn("line", style="bold cyan"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TextColumn("[bold green]({task.fields[alive]} alive)[/bold green]"),
            TimeElapsedColumn(),
            console=console,
            refresh_per_second=10,
        )
        with progress:
            task = progress.add_task("TCP Handshake", total=total, alive=0)

            def _rich_cb(done: int, total_items: int, alive_count: int) -> None:
                progress.update(task, completed=done, alive=alive_count)

            yield _rich_cb
    else:
        def _fallback_cb(done: int, total_items: int, alive_count: int) -> None:
            print(f"TCP Handshake: {done}/{total_items} ({alive_count} alive)", end="\r")

        yield _fallback_cb
        print()

