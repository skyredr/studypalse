from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import F, Q
from django.utils import timezone


class Book(models.Model):
    title = models.CharField(max_length=200)
    author = models.CharField(max_length=200)
    total_copies = models.PositiveIntegerField(default=1)
    available_copies = models.PositiveIntegerField(default=1)

    class Meta:
        ordering = ["title", "author"]
        constraints = [
            models.CheckConstraint(
                condition=Q(total_copies__gte=1),
                name="book_total_copies_positive",
            ),
            models.CheckConstraint(
                condition=Q(available_copies__gte=0)
                & Q(available_copies__lte=F("total_copies")),
                name="book_available_copies_in_range",
            ),
        ]

    def clean(self):
        if self.available_copies > self.total_copies:
            raise ValidationError(
                {"available_copies": "Available copies cannot exceed total copies."}
            )

    def __str__(self):
        return f"{self.title} by {self.author}"


class BorrowRecord(models.Model):
    book = models.ForeignKey(
        Book,
        on_delete=models.PROTECT,
        related_name="borrow_records",
    )
    borrower = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="borrow_records",
    )
    borrow_date = models.DateField(default=timezone.localdate)
    due_date = models.DateField()
    returned = models.BooleanField(default=False)
    returned_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["due_date", "book__title"]
        constraints = [
            models.UniqueConstraint(
                fields=["book", "borrower"],
                condition=Q(returned=False),
                name="unique_active_borrow_per_user_book",
            ),
        ]

    def clean(self):
        if self.due_date and self.borrow_date and self.due_date < self.borrow_date:
            raise ValidationError({"due_date": "Due date cannot be before borrow date."})

    def __str__(self):
        status = "returned" if self.returned else "active"
        return f"{self.book} borrowed by {self.borrower} ({status})"


class BorrowRequest(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"

    requester = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="borrow_requests",
    )
    resource_name = models.CharField(max_length=200)
    student_id = models.CharField(max_length=50)
    requested_at = models.DateTimeField(default=timezone.now)
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.PENDING,
    )

    class Meta:
        ordering = ["-requested_at", "resource_name"]

    def __str__(self):
        return f"{self.resource_name} requested by {self.student_id} ({self.get_status_display()})"


class StudyNote(models.Model):
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="owned_study_notes",
    )
    borrower = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="borrowed_study_notes",
        null=True,
        blank=True,
    )
    ciphertext = models.TextField()
    original_ciphertext = models.TextField()
    is_shareable = models.BooleanField(default=False)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)
    borrowed_at = models.DateTimeField(null=True, blank=True)
    returned_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-updated_at", "-pk"]

    def save(self, *args, **kwargs):
        if self.pk:
            self.original_ciphertext = type(self).objects.values_list(
                "original_ciphertext", flat=True
            ).get(pk=self.pk)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"Encrypted study note #{self.pk}"
