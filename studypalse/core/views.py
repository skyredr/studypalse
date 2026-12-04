from datetime import timedelta
import json
import os

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.conf import settings
from django.contrib.auth import views as auth_views
from django.contrib.auth import login as auth_login
from django.db import IntegrityError, transaction
from django.db.models import F, Q
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from study_pulse_crypto import decrypt_note_payload, encrypt_note_payload

from .forms import (
    BorrowRequestForm,
    UniversityEmailSignupForm,
    UsernameOrUniversityEmailAuthenticationForm,
)
from .models import Book, BorrowRecord, BorrowRequest, StudyNote

KEY_FILE = settings.STUDY_PULSE_STORAGE_DIR / "study_pulse.key"
DATA_FILE = settings.STUDY_PULSE_STORAGE_DIR / "encrypted_study_note.json"
BORROW_PERIOD_DAYS = 14


class StudyPulseLoginView(auth_views.LoginView):
    template_name = "core/login.html"
    authentication_form = UsernameOrUniversityEmailAuthenticationForm


def signup(request):
    if request.user.is_authenticated:
        return redirect("index")
    form = UniversityEmailSignupForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        auth_login(request, user, backend="django.contrib.auth.backends.ModelBackend")
        return redirect("index")

    return render(
        request,
        "core/signup.html",
        {
            "form": form,
        },
    )


def get_or_create_key():
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    key = AESGCM.generate_key(bit_length=256)
    KEY_FILE.write_bytes(key)
    return key

def create_tampered_demo_record(key):
    nonce = os.urandom(12)
    ciphertext = bytearray(
        AESGCM(key).encrypt(
            nonce,
            b"UA STUDYPALSE temporary tamper demo",
            None,
        )
    )
    ciphertext[0] ^= 0x01
    return {
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
    }


def inspect_saved_note(key):
    if not DATA_FILE.exists():
        return "missing", None, ""

    raw_record = ""
    try:
        raw_record = DATA_FILE.read_text(encoding="utf-8")
        record = json.loads(raw_record)
        plaintext = AESGCM(key).decrypt(
            bytes.fromhex(record["nonce"]),
            bytes.fromhex(record["ciphertext"]),
            None,
        ).decode("utf-8")
    except InvalidTag:
        return "invalid", None, raw_record
    except (OSError, KeyError, TypeError, ValueError):
        return "unreadable", None, raw_record
    return "verified", plaintext, raw_record


def build_study_note_context(user, key, search_query=""):
    normalized_query = search_query.casefold()
    visible_notes = []
    tampered_notes = []
    available_notes = []
    unavailable_shared_notes = False

    owned_or_borrowed = (
        StudyNote.objects.filter(Q(owner=user) | Q(borrower=user))
        .select_related("owner", "borrower")
        .order_by("-updated_at", "-pk")
    )
    for note in owned_or_borrowed:
        is_owner = note.owner_id == user.pk
        try:
            payload = decrypt_note_payload(note.ciphertext, key)
            title = payload["title"]
            content = payload["content"]
            if not isinstance(title, str) or not isinstance(content, str):
                raise ValueError("Invalid encrypted note fields")
        except (InvalidTag, KeyError, TypeError, ValueError, UnicodeDecodeError):
            tampered_notes.append({"note": note, "can_restore": is_owner})
            continue

        if normalized_query and normalized_query not in f"{title}\n{content}".casefold():
            continue
        visible_notes.append(
            {
                "note": note,
                "title": title,
                "content": content,
                "is_owner": is_owner,
            }
        )

    borrowable = (
        StudyNote.objects.filter(
            is_shareable=True,
            borrower__isnull=True,
        )
        .exclude(owner=user)
        .select_related("owner")
        .order_by("-updated_at", "-pk")
    )
    for note in borrowable:
        try:
            payload = decrypt_note_payload(note.ciphertext, key)
            title = payload["title"]
            content = payload["content"]
            if not isinstance(title, str) or not isinstance(content, str):
                raise ValueError("Invalid encrypted note fields")
        except (InvalidTag, KeyError, TypeError, ValueError, UnicodeDecodeError):
            unavailable_shared_notes = True
            continue

        if normalized_query and normalized_query not in f"{title}\n{content}".casefold():
            continue
        available_notes.append({"note": note, "title": title, "content": content})

    return {
        "study_note_cards": visible_notes,
        "tampered_study_notes": tampered_notes,
        "available_study_notes": available_notes,
        "unavailable_shared_notes": unavailable_shared_notes,
    }


@login_required
def index(request):
    msg = None
    is_error = False
    result_note = None
    search_msg = None
    search_is_error = False
    search_query = ""
    study_note_search_query = ""
    valid_views = {"home-view", "notes-view", "tamper-view", "borrowing-view", "json-view"}
    requested_view = request.GET.get("tab", "home-view")
    active_view = requested_view if requested_view in valid_views else "home-view"

    key = get_or_create_key()

    if request.method == "POST":
        action = request.POST.get("action")
        if action in {"tamper_test", "decrypt_tampered"}:
            active_view = "tamper-view"
        elif action in {
            "encrypt",
            "decrypt",
            "search",
            "save_study_note",
            "search_study_notes",
            "borrow_study_note",
            "return_study_note",
            "restore_study_note",
        }:
            active_view = "notes-view"

        # 1. ENCRYPT ACTION
        if action == "encrypt":
            note = request.POST.get("study_note", "").strip()
            if note:
                aesgcm = AESGCM(key)
                nonce = os.urandom(12)  # 96-bit nonce
                ciphertext = aesgcm.encrypt(nonce, note.encode("utf-8"), None)
                
                record = {
                    "algorithm": "AES-256-GCM",
                    "nonce": nonce.hex(),
                    "ciphertext": ciphertext.hex()
                }
                request.session.pop("tampered_note_record", None)
                DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
                DATA_FILE.write_text(json.dumps(record, indent=2), encoding="utf-8")
                msg = "Successfully encrypted and saved note using AES-256-GCM!"
            else:
                msg = "Please enter a study note to encrypt."
                is_error = True

        # 2. DECRYPT ACTION
        elif action == "decrypt":
            note_status, recovered, _ = inspect_saved_note(key)
            if note_status == "verified":
                result_note = recovered
                msg = "Decryption & authentication verification successful!"
            elif note_status == "invalid":
                msg = "INTEGRITY FAILURE: The saved note was modified or its key changed. Re-enter the note and encrypt it again."
                is_error = True
            elif note_status == "missing":
                msg = "No encrypted note file found."
                is_error = True
            else:
                msg = "Decryption error: the encrypted note file is invalid or unreadable."
                is_error = True

        elif action == "search":
            search_query = request.POST.get("search_query", "").strip()
            if not search_query:
                search_msg = "Enter a search term."
                search_is_error = True
            else:
                note_status, recovered, _ = inspect_saved_note(key)
                if note_status == "verified":
                    if search_query.casefold() in recovered.casefold():
                        search_msg = "Match found in the saved encrypted note."
                    else:
                        search_msg = "No match found in the saved encrypted note."
                elif note_status == "missing":
                    search_msg = "No encrypted note file found."
                    search_is_error = True
                elif note_status == "invalid":
                    search_msg = "The saved note failed its integrity check."
                    search_is_error = True
                else:
                    search_msg = "The encrypted note file is invalid or unreadable."
                    search_is_error = True

        elif action == "save_study_note":
            title = request.POST.get("note_title", "").strip()
            content = request.POST.get("note_content", "").strip()
            if not title or not content:
                messages.error(request, "Enter both a title and note content.")
            else:
                encrypted_record = encrypt_note_payload(
                    {"title": title, "content": content},
                    key,
                )
                serialized_record = json.dumps(encrypted_record, separators=(",", ":"))
                StudyNote.objects.create(
                    owner=request.user,
                    ciphertext=serialized_record,
                    original_ciphertext=serialized_record,
                    is_shareable=request.POST.get("is_shareable") == "on",
                )
                messages.success(request, "Encrypted study note saved.")
            return redirect(f"{reverse('index')}?tab=notes-view")

        elif action == "search_study_notes":
            study_note_search_query = request.POST.get("study_note_search", "").strip()

        elif action == "borrow_study_note":
            try:
                note_id = int(request.POST.get("study_note_id", ""))
                with transaction.atomic():
                    note = (
                        StudyNote.objects.select_for_update()
                        .filter(
                            pk=note_id,
                            is_shareable=True,
                            borrower__isnull=True,
                        )
                        .exclude(owner=request.user)
                        .get()
                    )
                    decrypt_note_payload(note.ciphertext, key)
                    note.borrower = request.user
                    note.borrowed_at = timezone.now()
                    note.returned_at = None
                    note.save(update_fields=["borrower", "borrowed_at", "returned_at", "updated_at"])
            except (StudyNote.DoesNotExist, InvalidTag, KeyError, TypeError, ValueError):
                messages.error(request, "That note is unavailable or failed its integrity check.")
            else:
                messages.success(request, "Encrypted note borrowed.")
            return redirect(f"{reverse('index')}?tab=notes-view")

        elif action == "return_study_note":
            try:
                note_id = int(request.POST.get("study_note_id", ""))
                with transaction.atomic():
                    note = StudyNote.objects.select_for_update().get(
                        pk=note_id,
                        borrower=request.user,
                    )
                    note.borrower = None
                    note.borrowed_at = None
                    note.returned_at = timezone.now()
                    note.save(update_fields=["borrower", "borrowed_at", "returned_at", "updated_at"])
            except (StudyNote.DoesNotExist, TypeError, ValueError):
                messages.error(request, "That borrowed note could not be returned.")
            else:
                messages.success(request, "Encrypted note returned.")
            return redirect(f"{reverse('index')}?tab=notes-view")

        elif action == "restore_study_note":
            try:
                note_id = int(request.POST.get("study_note_id", ""))
                note = StudyNote.objects.get(pk=note_id, owner=request.user)
                payload = decrypt_note_payload(note.original_ciphertext, key)
                if not isinstance(payload.get("title"), str) or not isinstance(payload.get("content"), str):
                    raise ValueError("Invalid original note payload")
                note.ciphertext = note.original_ciphertext
                note.save(update_fields=["ciphertext", "updated_at"])
            except (StudyNote.DoesNotExist, InvalidTag, KeyError, TypeError, ValueError):
                messages.error(request, "The original ciphertext could not be verified; the note remains hidden.")
            else:
                messages.success(request, "The first verified ciphertext was restored.")
            return redirect(f"{reverse('index')}?tab=notes-view")

        # 3. TAMPER DEMO ACTION
        elif action == "tamper_test":
            request.session["tampered_note_record"] = create_tampered_demo_record(key)
            messages.success(
                request,
                "Step 1 complete: a temporary sample was modified. Your saved note remains untouched. Run step 2 to verify it.",
            )
            return redirect(f"{reverse('index')}?tab=tamper-view")

        elif action == "decrypt_tampered":
            record = request.session.pop("tampered_note_record", None)
            if record is None:
                messages.error(
                    request,
                    "No tamper sample is waiting for verification. Run step 1 first.",
                )
                return redirect(f"{reverse('index')}?tab=tamper-view")

            try:
                AESGCM(key).decrypt(
                    bytes.fromhex(record["nonce"]),
                    bytes.fromhex(record["ciphertext"]),
                    None,
                )
            except InvalidTag:
                messages.success(
                    request,
                    "Tamper demo passed: AES-GCM rejected the modified temporary sample. Your saved note was not tested or changed.",
                )
            except (KeyError, TypeError, ValueError):
                messages.error(
                    request,
                    "The temporary tamper sample is invalid. Run step 1 again.",
                )
            else:
                messages.error(
                    request,
                    "Tamper test failed: the modified sample passed integrity verification.",
                )
            return redirect(f"{reverse('index')}?tab=tamper-view")

    note_integrity_status, _, json_display = inspect_saved_note(key)

    study_note_context = build_study_note_context(
        request.user,
        key,
        study_note_search_query,
    )

    active_borrow_records = BorrowRecord.objects.none()
    borrow_requests = BorrowRequest.objects.none()
    if request.user.is_authenticated:
        active_borrow_records = (
            BorrowRecord.objects.filter(borrower=request.user, returned=False)
            .select_related("book")
        )
        borrow_requests = BorrowRequest.objects.filter(requester=request.user)

    context = {
        "msg": msg,
        "is_error": is_error,
        "result_note": result_note,
        "search_msg": search_msg,
        "search_is_error": search_is_error,
        "search_query": search_query,
        "study_note_search_query": study_note_search_query,
        "study_note_search_msg": (
            f"{len(study_note_context['study_note_cards']) + len(study_note_context['available_study_notes'])} matching accessible note(s)."
            if study_note_search_query
            else None
        ),
        **study_note_context,
        "json_display": json_display,
        "note_integrity_status": note_integrity_status,
        "active_view": active_view,
        "active_borrow_records": active_borrow_records,
        "borrow_requests": borrow_requests,
        "active_borrow_count": BorrowRecord.objects.filter(returned=False).count(),
        "protected_note_count": int(note_integrity_status != "missing"),
    }
    return render(request, "core/index.html", context)


@login_required
def submit_borrow_request(request):
    borrowing_url = f"{reverse('index')}?tab=borrowing-view"
    if request.method != "POST":
        return redirect(borrowing_url)

    form = BorrowRequestForm(request.POST)
    if not form.is_valid():
        errors = "; ".join(
            f"{form.fields[field].label}: {error}"
            for field, field_errors in form.errors.items()
            for error in field_errors
        )
        messages.error(request, f"Could not submit the borrow request. {errors}")
        return redirect(borrowing_url)

    BorrowRequest.objects.create(
        requester=request.user,
        resource_name=form.cleaned_data["resource_name"],
        student_id=form.cleaned_data["student_id"],
    )
    messages.success(request, "Borrow request submitted for administrator review.")
    return redirect(borrowing_url)


@login_required
def borrow_book(request, book_id=None):
    borrowing_url = f"{reverse('index')}?tab=borrowing-view"
    if request.method != "POST":
        return redirect(borrowing_url)

    if book_id is None:
        book_id = request.POST.get("book_id")
    try:
        book_id = int(book_id)
    except (TypeError, ValueError):
        messages.error(request, "Choose a book from the catalog before submitting.")
        return redirect(borrowing_url)

    try:
        with transaction.atomic():
            book = Book.objects.select_for_update().get(pk=book_id)
            if BorrowRecord.objects.filter(
                book=book,
                borrower=request.user,
                returned=False,
            ).exists():
                messages.error(request, "You already have this book checked out.")
            else:
                updated = Book.objects.filter(
                    pk=book.pk,
                    available_copies__gt=0,
                ).update(available_copies=F("available_copies") - 1)
                if not updated:
                    messages.error(request, "No copies of this book are currently available.")
                else:
                    borrow_date = timezone.localdate()
                    BorrowRecord.objects.create(
                        book=book,
                        borrower=request.user,
                        borrow_date=borrow_date,
                        due_date=borrow_date + timedelta(days=BORROW_PERIOD_DAYS),
                    )
                    messages.success(
                        request,
                        f"You borrowed “{book.title}”. It is due in {BORROW_PERIOD_DAYS} days.",
                    )
    except Book.DoesNotExist:
        messages.error(request, "That book is no longer available.")
    except IntegrityError:
        if BorrowRecord.objects.filter(
            book_id=book_id,
            borrower=request.user,
            returned=False,
        ).exists():
            messages.error(request, "You already have this book checked out.")
        else:
            raise

    return redirect(borrowing_url)


@login_required
def return_book(request, borrow_record_id):
    borrowing_url = f"{reverse('index')}?tab=borrowing-view"
    if request.method != "POST":
        return redirect(borrowing_url)

    with transaction.atomic():
        record = (
            BorrowRecord.objects.select_for_update()
            .filter(
                pk=borrow_record_id,
                borrower=request.user,
                returned=False,
            )
            .first()
        )
        if record is None:
            messages.error(request, "That active borrowing record was not found.")
        else:
            updated = Book.objects.filter(
                pk=record.book_id,
                available_copies__lt=F("total_copies"),
            ).update(available_copies=F("available_copies") + 1)
            if not updated:
                messages.error(
                    request,
                    "The book inventory is inconsistent. Ask an administrator to review it.",
                )
            else:
                record.returned = True
                record.returned_at = timezone.now()
                record.save(update_fields=["returned", "returned_at"])
                messages.success(request, f"You returned “{record.book.title}”.")

    return redirect(borrowing_url)