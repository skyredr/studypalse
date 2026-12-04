import json
import tempfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.sites.models import Site
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount.models import SocialApp
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .adapters import UniversityAccountAdapter, UniversitySocialAccountAdapter
from .models import Book, BorrowRecord, BorrowRequest, StudyNote
from .views import create_tampered_demo_record


class BrandingAndThemeTests(TestCase):
    def setUp(self):
        user = get_user_model().objects.create_user(
            username="dashboard-student",
            password="test-password-123",
        )
        self.client.force_login(user)

    def test_index_contains_branding_and_theme_toggle(self):
        response = self.client.get(reverse("index"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "UA STUDYPALSE")
        self.assertContains(response, "school-logo.png")
        self.assertContains(response, 'id="themeToggle"')
        self.assertContains(response, "ua-studypalse-theme")
        self.assertContains(response, "1. Deliberately Flip Ciphertext Hex Bits")
        self.assertContains(response, "2. Attempt Decryption on Tampered Data")
        self.assertNotContains(response, "Tamper demo passed")
        self.assertNotContains(response, "Tampered sample prepared")

    def test_all_html_pages_include_the_school_logo_favicon(self):
        anonymous_client = Client()
        pages = (
            ("dashboard", self.client, reverse("index")),
            ("login", anonymous_client, reverse("login")),
            ("signup", anonymous_client, reverse("signup")),
            ("logout", anonymous_client, reverse("logout_done")),
        )
        favicon = '<link rel="icon" type="image/png" href="/static/core/school-logo.png">'

        for page_name, client, url in pages:
            with self.subTest(page=page_name):
                response = client.get(url)
                self.assertEqual(response.status_code, 200)
                self.assertContains(response, favicon, html=False)

    def test_tamper_demo_changes_ciphertext_and_aes_gcm_rejects_it(self):
        key = AESGCM.generate_key(bit_length=256)
        nonce = b"\x00" * 12
        plaintext = b"UA STUDYPALSE temporary tamper demo"
        original = AESGCM(key).encrypt(nonce, plaintext, None)

        with patch("core.views.os.urandom", return_value=nonce):
            tampered_record = create_tampered_demo_record(key)

        tampered = bytes.fromhex(tampered_record["ciphertext"])
        self.assertEqual(tampered[0], original[0] ^ 0x01)
        self.assertEqual(tampered[1:], original[1:])
        with self.assertRaises(InvalidTag):
            AESGCM(key).decrypt(nonce, tampered, None)

    def test_tamper_simulation_does_not_modify_saved_note(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            key_file = Path(temp_dir) / "study_pulse.key"
            data_file = Path(temp_dir) / "encrypted_study_note.json"
            with patch("core.views.KEY_FILE", key_file), patch("core.views.DATA_FILE", data_file):
                self.client.post(
                    reverse("index"),
                    {"action": "encrypt", "study_note": "Test note remains safe"},
                )
                original_record = data_file.read_bytes()

                response = self.client.post(
                    reverse("index"),
                    {"action": "tamper_test"},
                    follow=True,
                )

                self.assertContains(response, "Step 1 complete")
                self.assertEqual(response.context["active_view"], "tamper-view")
                self.assertContains(response, 'id="tamper-view" class="tab-view-panel active"')
                self.assertEqual(data_file.read_bytes(), original_record)

                response = self.client.post(
                    reverse("index"),
                    {"action": "decrypt_tampered"},
                    follow=True,
                )
                self.assertContains(response, "Tamper demo passed: AES-GCM rejected the modified temporary sample")
                self.assertEqual(response.context["active_view"], "tamper-view")
                self.assertEqual(data_file.read_bytes(), original_record)

                response = self.client.get(f"{reverse('index')}?tab=tamper-view")
                self.assertNotContains(response, "Tamper demo passed")
                self.assertNotContains(response, "No tamper sample is waiting")

                response = self.client.post(
                    reverse("index"),
                    {"action": "decrypt"},
                )
                self.assertEqual(
                    response.context["msg"],
                    "Decryption & authentication verification successful!",
                )
                self.assertContains(response, "Test note remains safe")

    def test_secure_note_creates_missing_storage_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "not-created-yet"
            key_file = storage_dir / "study_pulse.key"
            data_file = storage_dir / "encrypted_study_note.json"
            with patch("core.views.KEY_FILE", key_file), patch("core.views.DATA_FILE", data_file):
                response = self.client.post(
                    reverse("index"),
                    {"action": "encrypt", "study_note": "Vercel storage regression"},
                )

            self.assertEqual(response.status_code, 200)
            self.assertTrue(key_file.is_file())
            self.assertTrue(data_file.is_file())
            self.assertContains(response, "Successfully encrypted and saved note")

    def test_secure_note_search_reports_match_and_no_match(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            key_file = Path(temp_dir) / "study_pulse.key"
            data_file = Path(temp_dir) / "encrypted_study_note.json"
            with patch("core.views.KEY_FILE", key_file), patch("core.views.DATA_FILE", data_file):
                self.client.post(
                    reverse("index"),
                    {"action": "encrypt", "study_note": "Chapter 3 reviewer: binary trees"},
                )
                matched = self.client.post(
                    reverse("index"),
                    {"action": "search", "search_query": "chapter 3 reviewer"},
                )
                unmatched = self.client.post(
                    reverse("index"),
                    {"action": "search", "search_query": "calculus"},
                )

            self.assertEqual(matched.context["active_view"], "notes-view")
            self.assertContains(matched, "Match found in the saved encrypted note.")
            self.assertContains(unmatched, "No match found in the saved encrypted note.")

    def test_tamper_demo_works_even_when_saved_note_is_corrupted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            key_file = Path(temp_dir) / "study_pulse.key"
            data_file = Path(temp_dir) / "encrypted_study_note.json"
            with patch("core.views.KEY_FILE", key_file), patch("core.views.DATA_FILE", data_file):
                self.client.post(
                    reverse("index"),
                    {"action": "encrypt", "study_note": "Original note"},
                )
                record = json.loads(data_file.read_text(encoding="utf-8"))
                ciphertext = bytearray.fromhex(record["ciphertext"])
                ciphertext[-1] ^= 0xFF
                record["ciphertext"] = ciphertext.hex()
                data_file.write_text(json.dumps(record), encoding="utf-8")
                damaged_record = data_file.read_bytes()

                response = self.client.post(
                    reverse("index"),
                    {"action": "tamper_test"},
                    follow=True,
                )

                self.assertEqual(response.context["active_view"], "tamper-view")
                self.assertContains(response, "Step 1 complete")
                self.assertNotContains(response, "saved note is damaged")
                self.assertEqual(data_file.read_bytes(), damaged_record)

                response = self.client.post(
                    reverse("index"),
                    {"action": "decrypt_tampered"},
                    follow=True,
                )
                self.assertContains(response, "Tamper demo passed: AES-GCM rejected the modified temporary sample")
                self.assertEqual(data_file.read_bytes(), damaged_record)

    def test_second_tamper_step_requires_step_one_sample(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            key_file = Path(temp_dir) / "study_pulse.key"
            data_file = Path(temp_dir) / "encrypted_study_note.json"
            with patch("core.views.KEY_FILE", key_file), patch("core.views.DATA_FILE", data_file):
                response = self.client.post(
                    reverse("index"),
                    {"action": "decrypt_tampered"},
                    follow=True,
                )

                self.assertEqual(response.context["active_view"], "tamper-view")
                self.assertContains(response, "No tamper sample is waiting for verification. Run step 1 first.")
                self.assertNotContains(response, "Tamper demo passed")

    def test_dashboard_integrity_status_reflects_saved_note_verification(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            key_file = Path(temp_dir) / "study_pulse.key"
            data_file = Path(temp_dir) / "encrypted_study_note.json"
            with patch("core.views.KEY_FILE", key_file), patch("core.views.DATA_FILE", data_file):
                response = self.client.get(reverse("index"))
                self.assertContains(response, "No Saved Note")
                self.assertNotContains(response, "100% Authentic")

                self.client.post(
                    reverse("index"),
                    {"action": "encrypt", "study_note": "A verified study note"},
                )
                response = self.client.get(reverse("index"))
                self.assertContains(response, "Saved note authentication passed")

                record = json.loads(data_file.read_text(encoding="utf-8"))
                ciphertext = bytearray.fromhex(record["ciphertext"])
                ciphertext[-1] ^= 0xFF
                record["ciphertext"] = ciphertext.hex()
                data_file.write_text(json.dumps(record), encoding="utf-8")

                response = self.client.get(reverse("index"))
                self.assertContains(response, "Verification Failed")
                self.assertContains(response, "Saved note is damaged or its key is invalid")


class AuthenticationAndBorrowingTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="student",
            password="test-password-123",
            email="student@ua.edu.ph",
        )
        self.other_user = get_user_model().objects.create_user(
            username="another-student",
            password="test-password-456",
        )
        self.book = Book.objects.create(
            title="Introduction to Computing",
            author="A. Student",
            total_copies=2,
            available_copies=2,
        )

    def test_login_and_logout(self):
        response = self.client.get(reverse("login"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Username")
        self.assertContains(response, "Password")

        response = self.client.post(
            reverse("login"),
            {"username": "student", "password": "test-password-123"},
        )
        self.assertRedirects(response, reverse("index"))
        dashboard = self.client.get(reverse("index"))
        self.assertContains(dashboard, "Log Out (student)")
        for tab in ("Home Dashboard", "Secure Notes", "Tamper Demo", "Borrowing", "JSON Data"):
            self.assertContains(dashboard, tab)

        response = self.client.post(reverse("logout"), follow=True)
        self.assertRedirects(response, reverse("login"))
        self.assertContains(response, "Sign in to access your dashboard and study tools.")
        self.assertNotContains(response, "Home Dashboard")
        self.assertRedirects(self.client.get(reverse("index")), f"{reverse('login')}?next=/")

    def test_login_accepts_ua_email_for_local_account(self):
        response = self.client.post(
            reverse("login"),
            {"username": "STUDENT@UA.EDU.PH", "password": "test-password-123"},
        )

        self.assertRedirects(response, reverse("index"))
        self.assertTrue(self.client.session.get("_auth_user_id"))

    def test_signup_page_uses_email_signup_without_google_button(self):
        response = self.client.get(reverse("signup"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Create your account with your University of the Assumption email address.")
        self.assertNotContains(response, "Continue with Google")
        self.assertNotContains(response, "GOOGLE_OAUTH_CLIENT_ID")
        self.assertContains(response, "name=\"csrfmiddlewaretoken\"")
        self.assertContains(response, reverse("login"))

    def test_login_page_has_no_google_ui_even_when_social_app_is_configured(self):
        app = SocialApp.objects.create(
            provider="google",
            name="Google",
            client_id="test-client-id",
            secret="test-client-secret",
        )
        app.sites.add(Site.objects.get(pk=1))

        response = self.client.get(reverse("login"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Username or UA email")
        self.assertNotContains(response, "Continue with Google")
        self.assertNotContains(response, "Google sign-in")
        self.assertNotContains(response, 'action="/accounts/google/login/')
        self.assertNotContains(response, '<div class="text-center text-secondary my-3">or</div>')

    def test_email_signup_creates_account_and_logs_user_in(self):
        response = self.client.post(
            reverse("signup"),
            {
                "full_name": "  New   Student ",
                "email": "New.Student@UA.EDU.PH",
                "password1": "Secure.Passphrase2026!",
                "password2": "Secure.Passphrase2026!",
            },
        )

        self.assertRedirects(response, reverse("index"))
        user = get_user_model().objects.get(email="new.student@ua.edu.ph")
        self.assertEqual(user.first_name, "New Student")
        self.assertTrue(user.check_password("Secure.Passphrase2026!"))
        self.assertEqual(
            str(self.client.session["_auth_user_id"]),
            str(user.pk),
        )

    def test_email_signup_rejects_non_university_address(self):
        response = self.client.post(
            reverse("signup"),
            {
                "full_name": "External User",
                "email": "user@example.com",
                "password1": "Secure.Passphrase2026!",
                "password2": "Secure.Passphrase2026!",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Use your @ua.edu.ph email address.")
        self.assertFalse(get_user_model().objects.filter(email="user@example.com").exists())

    @override_settings(
        GOOGLE_OAUTH_CLIENT_ID="test-client-id",
        GOOGLE_OAUTH_CLIENT_SECRET="test-client-secret",
        SOCIALACCOUNT_PROVIDERS={
            "google": {
                "APP": {
                    "client_id": "test-client-id",
                    "secret": "test-client-secret",
                    "key": "",
                },
                "SCOPE": ["profile", "email"],
            }
        },
    )
    def test_environment_credentials_take_precedence_over_admin_google_app(self):
        app = SocialApp.objects.create(
            provider="google",
            name="Google Admin",
            client_id="admin-client-id",
            secret="admin-client-secret",
        )
        app.sites.add(Site.objects.get(pk=1))

        response = self.client.post(reverse("google_login"))

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.url.startswith("https://accounts.google.com/"))

    def test_invalid_login_shows_standard_account_help(self):
        response = self.client.post(
            reverse("login"),
            {"username": "unknown@ua.edu.ph", "password": "wrong-password"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "We couldn't sign you in",
            response.context["form"].non_field_errors()[0],
        )
        self.assertNotContains(response, "Use your UA STUDYPALSE password")

    def test_anonymous_user_cannot_borrow(self):
        response = self.client.post(
            reverse("borrow_book", args=[self.book.pk]),
        )

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={reverse('borrow_book', args=[self.book.pk])}",
        )
        self.book.refresh_from_db()
        self.assertEqual(self.book.available_copies, 2)
        self.assertFalse(BorrowRecord.objects.exists())

    def test_anonymous_user_cannot_submit_borrow_request(self):
        response = self.client.post(
            reverse("submit_borrow_request"),
            {"resource_name": "Calculator", "student_id": "UA-123"},
        )

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={reverse('submit_borrow_request')}",
        )
        self.assertFalse(BorrowRequest.objects.exists())

    def test_anonymous_visitor_is_redirected_to_login(self):
        response = self.client.get(f"{reverse('index')}?tab=borrowing-view")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.url,
            f"{reverse('login')}?next=/%3Ftab%3Dborrowing-view",
        )

    def test_login_returns_to_requested_site_tab(self):
        target = f"{reverse('index')}?tab=borrowing-view"
        response = self.client.get(target)
        self.assertEqual(response.status_code, 302)

        response = self.client.post(
            reverse("login"),
            {
                "username": "student",
                "password": "test-password-123",
                "next": target,
            },
        )

        self.assertRedirects(response, target)
        dashboard = self.client.get(target)
        self.assertEqual(dashboard.status_code, 200)
        self.assertContains(dashboard, "Borrowing")
        self.assertContains(dashboard, 'placeholder="Student ID"')

    def test_borrowing_tab_submits_and_displays_pending_resource_request(self):
        self.client.force_login(self.user)

        response = self.client.get(f"{reverse('index')}?tab=borrowing-view")

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Academic Borrowing")
        self.assertContains(response, "Resource item name")
        self.assertContains(response, "Student ID")
        self.assertContains(response, "Submit Borrow Request")
        self.assertContains(response, "Borrow Requests")
        self.assertNotContains(response, "No books have been added")
        self.assertNotContains(response, self.book.title)

        response = self.client.post(
            reverse("submit_borrow_request"),
            {"resource_name": "  Scientific   calculator  ", "student_id": " UA-2026-01 "},
            follow=True,
        )

        self.assertContains(response, "Borrow request submitted for administrator review.")
        self.assertContains(response, "Scientific calculator")
        self.assertContains(response, "UA-2026-01")
        self.assertContains(response, "Pending")
        borrow_request = BorrowRequest.objects.get()
        self.assertEqual(borrow_request.requester, self.user)
        self.assertEqual(borrow_request.resource_name, "Scientific calculator")
        self.assertEqual(borrow_request.student_id, "UA-2026-01")
        self.assertEqual(borrow_request.status, BorrowRequest.Status.PENDING)
        self.assertFalse(BorrowRecord.objects.exists())
        self.book.refresh_from_db()
        self.assertEqual(self.book.available_copies, 2)

    def test_borrowing_form_rejects_missing_resource_or_student_id(self):
        self.client.force_login(self.user)

        response = self.client.post(
            reverse("submit_borrow_request"),
            {"resource_name": "Calculator", "student_id": ""},
            follow=True,
        )

        self.assertContains(response, "Student ID: This field is required.")
        self.assertFalse(BorrowRequest.objects.exists())
        self.assertFalse(BorrowRecord.objects.exists())
        self.book.refresh_from_db()
        self.assertEqual(self.book.available_copies, 2)

    def test_borrow_decrements_inventory_and_prevents_duplicate_active_loans(self):
        self.client.force_login(self.user)
        borrow_url = reverse("borrow_book", args=[self.book.pk])

        response = self.client.post(borrow_url, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "You borrowed")
        self.assertContains(response, "Active Borrow Records")
        self.assertContains(response, "Return")

        self.book.refresh_from_db()
        record = BorrowRecord.objects.get(book=self.book, borrower=self.user, returned=False)
        self.assertEqual(self.book.available_copies, 1)
        self.assertEqual(record.borrow_date, timezone.localdate())
        self.assertEqual((record.due_date - record.borrow_date).days, 14)

        response = self.client.post(borrow_url, follow=True)
        self.assertContains(response, "already have this book checked out")
        self.book.refresh_from_db()
        self.assertEqual(self.book.available_copies, 1)
        self.assertEqual(
            BorrowRecord.objects.filter(book=self.book, borrower=self.user, returned=False).count(),
            1,
        )

    def test_cannot_borrow_when_all_copies_are_unavailable(self):
        self.book.available_copies = 0
        self.book.save(update_fields=["available_copies"])
        self.client.force_login(self.user)

        response = self.client.post(
            reverse("borrow_book", args=[self.book.pk]),
            follow=True,
        )

        self.assertContains(response, "No copies of this book are currently available")
        self.assertFalse(BorrowRecord.objects.exists())

    def test_return_restores_inventory_and_only_borrower_can_return(self):
        self.book.available_copies = 1
        self.book.save(update_fields=["available_copies"])
        record = BorrowRecord.objects.create(
            book=self.book,
            borrower=self.user,
            borrow_date=timezone.localdate(),
            due_date=timezone.localdate() + timedelta(days=14),
        )
        self.client.force_login(self.other_user)

        response = self.client.post(
            reverse("return_book", args=[record.pk]),
            follow=True,
        )
        self.assertContains(response, "active borrowing record was not found")
        record.refresh_from_db()
        self.book.refresh_from_db()
        self.assertFalse(record.returned)
        self.assertEqual(self.book.available_copies, 1)

        self.client.force_login(self.user)
        response = self.client.post(
            reverse("return_book", args=[record.pk]),
            follow=True,
        )
        self.assertContains(response, "You returned")
        record.refresh_from_db()
        self.book.refresh_from_db()
        self.assertTrue(record.returned)
        self.assertIsNotNone(record.returned_at)
        self.assertEqual(self.book.available_copies, 2)


class StudyNoteLoanTests(TestCase):
    def setUp(self):
        self.owner = get_user_model().objects.create_user(
            username="note-owner",
            password="test-password-123",
        )
        self.borrower = get_user_model().objects.create_user(
            username="note-borrower",
            password="test-password-456",
        )
        self.key = AESGCM.generate_key(bit_length=256)

    def test_encrypted_note_can_be_borrowed_searched_and_returned(self):
        with patch("core.views.get_or_create_key", return_value=self.key):
            self.client.force_login(self.owner)
            response = self.client.post(
                reverse("index"),
                {
                    "action": "save_study_note",
                    "note_title": "Chapter 3 reviewer",
                    "note_content": "Binary trees and traversal practice",
                    "is_shareable": "on",
                },
                follow=True,
            )

            note = StudyNote.objects.get(owner=self.owner)
            self.assertEqual(note.ciphertext, note.original_ciphertext)
            self.assertNotIn("Chapter 3 reviewer", note.ciphertext)
            self.assertNotIn("Binary trees", note.ciphertext)
            self.assertContains(response, "Chapter 3 reviewer")

            self.client.force_login(self.borrower)
            available_response = self.client.get("/?tab=notes-view")
            self.assertContains(available_response, "Chapter 3 reviewer")
            self.assertContains(available_response, "Borrow")

            borrowed_response = self.client.post(
                reverse("index"),
                {"action": "borrow_study_note", "study_note_id": note.pk},
                follow=True,
            )
            note.refresh_from_db()
            self.assertEqual(note.borrower, self.borrower)
            self.assertIsNotNone(note.borrowed_at)
            self.assertContains(borrowed_response, "Binary trees and traversal practice")

            search_response = self.client.post(
                reverse("index"),
                {
                    "action": "search_study_notes",
                    "study_note_search": "TRAVERSAL",
                },
            )
            self.assertContains(search_response, "Chapter 3 reviewer")
            self.assertContains(search_response, "1 matching accessible note(s)")

            returned_response = self.client.post(
                reverse("index"),
                {"action": "return_study_note", "study_note_id": note.pk},
                follow=True,
            )
            note.refresh_from_db()
            self.assertIsNone(note.borrower)
            self.assertIsNone(note.borrowed_at)
            self.assertIsNotNone(note.returned_at)
            self.assertContains(returned_response, "Chapter 3 reviewer")
            self.assertContains(returned_response, "Available to Borrow")

    def test_tampered_note_is_hidden_until_original_ciphertext_is_restored(self):
        with patch("core.views.get_or_create_key", return_value=self.key):
            self.client.force_login(self.owner)
            self.client.post(
                reverse("index"),
                {
                    "action": "save_study_note",
                    "note_title": "Protected note title",
                    "note_content": "Protected private content",
                    "is_shareable": "on",
                },
            )
            note = StudyNote.objects.get(owner=self.owner)
            original_ciphertext = note.original_ciphertext
            damaged_record = json.loads(note.ciphertext)
            damaged_bytes = bytearray.fromhex(damaged_record["ciphertext"])
            damaged_bytes[0] ^= 0x01
            damaged_record["ciphertext"] = damaged_bytes.hex()
            note.ciphertext = json.dumps(damaged_record)
            note.save(update_fields=["ciphertext"])
            note.refresh_from_db()
            self.assertEqual(note.original_ciphertext, original_ciphertext)

            owner_response = self.client.get("/?tab=notes-view")
            self.assertContains(owner_response, "Integrity warning")
            self.assertNotContains(owner_response, "Protected note title")
            self.assertNotContains(owner_response, "Protected private content")
            self.assertContains(owner_response, "Restore First Valid Ciphertext")

            self.client.force_login(self.borrower)
            borrower_response = self.client.get("/?tab=notes-view")
            self.assertNotContains(borrower_response, "Protected note title")
            self.assertNotContains(borrower_response, "Protected private content")
            self.assertContains(borrower_response, "shared note is unavailable")

            self.client.force_login(self.owner)
            restored_response = self.client.post(
                reverse("index"),
                {"action": "restore_study_note", "study_note_id": note.pk},
                follow=True,
            )
            note.refresh_from_db()
            self.assertEqual(note.ciphertext, original_ciphertext)
            self.assertContains(restored_response, "Protected note title")
            self.assertContains(restored_response, "Protected private content")


class GoogleAccountRestrictionTests(TestCase):
    def setUp(self):
        self.adapter = UniversitySocialAccountAdapter()

    def create_social_login(self, email, verified=True):
        address = SimpleNamespace(email=email, verified=verified)
        return SimpleNamespace(
            user=SimpleNamespace(email=email),
            email_addresses=[address],
        )

    def test_only_verified_ua_edu_ph_accounts_can_sign_up_with_google(self):
        valid_account = self.create_social_login("student@ua.edu.ph")
        unverified_account = self.create_social_login("student@ua.edu.ph", verified=False)
        other_domain_account = self.create_social_login("student@example.com")

        self.assertTrue(self.adapter.is_open_for_signup(None, valid_account))
        self.assertFalse(self.adapter.is_open_for_signup(None, unverified_account))
        self.assertFalse(self.adapter.is_open_for_signup(None, other_domain_account))

    def test_google_login_rejects_accounts_outside_ua_domain(self):
        sociallogin = self.create_social_login("student@example.com")

        with self.assertRaises(ImmediateHttpResponse) as error:
            self.adapter.pre_social_login(None, sociallogin)

        self.assertEqual(error.exception.response.status_code, 403)

    def test_public_allauth_password_signup_is_disabled(self):
        self.assertFalse(UniversityAccountAdapter().is_open_for_signup(None))
