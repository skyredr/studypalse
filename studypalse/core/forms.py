from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError


class UsernameOrUniversityEmailAuthenticationForm(AuthenticationForm):
    error_messages = {
        "invalid_login": (
            "We couldn't sign you in. Check your username or UA email and password, "
            "or contact the administrator if you need an account."
        ),
        "inactive": "This account is inactive.",
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["username"].label = "Username or UA email"

    def clean(self):
        identifier = self.cleaned_data.get("username", "")
        if identifier.casefold().endswith("@ua.edu.ph"):
            matches = list(
                get_user_model()
                ._default_manager.filter(email__iexact=identifier)
                .order_by("pk")[:2]
            )
            if len(matches) == 1:
                self.cleaned_data["username"] = matches[0].get_username()
        return super().clean()


class UniversityEmailSignupForm(forms.Form):
    full_name = forms.CharField(
        max_length=150,
        label="Full Name",
        widget=forms.TextInput(
            attrs={"autocomplete": "name", "placeholder": "e.g. Mary Ohlson"}
        ),
    )
    email = forms.EmailField(
        max_length=150,
        label="Email Address",
        widget=forms.EmailInput(
            attrs={
                "autocomplete": "email",
                "placeholder": "yourname@ua.edu.ph",
            }
        ),
    )
    password1 = forms.CharField(
        label="Password",
        widget=forms.PasswordInput(
            attrs={"autocomplete": "new-password", "placeholder": "Create a password"}
        ),
    )
    password2 = forms.CharField(
        label="Confirm Password",
        widget=forms.PasswordInput(
            attrs={"autocomplete": "new-password", "placeholder": "Confirm password"}
        ),
    )

    def clean_full_name(self):
        return " ".join(self.cleaned_data["full_name"].split())

    def clean_email(self):
        email = self.cleaned_data["email"].strip().casefold()
        if not email.endswith("@ua.edu.ph"):
            raise ValidationError("Use your @ua.edu.ph email address.")

        user_model = get_user_model()
        if (
            user_model._default_manager.filter(email__iexact=email).exists()
            or user_model._default_manager.filter(username__iexact=email).exists()
        ):
            raise ValidationError("An account with this email already exists. Please log in.")
        return email

    def clean(self):
        cleaned_data = super().clean()
        password = cleaned_data.get("password1")
        password_confirmation = cleaned_data.get("password2")
        email = cleaned_data.get("email")
        full_name = cleaned_data.get("full_name", "")

        if password and password_confirmation and password != password_confirmation:
            self.add_error("password2", "The passwords do not match.")
        elif password and email:
            user = get_user_model()(username=email, email=email, first_name=full_name)
            try:
                validate_password(password, user=user)
            except ValidationError as error:
                self.add_error("password1", error)
        return cleaned_data

    def save(self):
        email = self.cleaned_data["email"]
        return get_user_model()._default_manager.create_user(
            username=email,
            email=email,
            first_name=self.cleaned_data["full_name"],
            password=self.cleaned_data["password1"],
        )


class BorrowRequestForm(forms.Form):
    resource_name = forms.CharField(
        max_length=200,
        label="Resource item name",
        widget=forms.TextInput(
            attrs={
                "placeholder": "Resource item name",
                "autocomplete": "off",
            }
        ),
    )
    student_id = forms.CharField(
        max_length=50,
        label="Student ID",
        widget=forms.TextInput(
            attrs={
                "placeholder": "Student ID",
                "autocomplete": "off",
            }
        ),
    )

    def clean_resource_name(self):
        return " ".join(self.cleaned_data["resource_name"].split())

    def clean_student_id(self):
        return self.cleaned_data["student_id"].strip()
