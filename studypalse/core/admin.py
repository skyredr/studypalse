from django.contrib import admin
from .models import Book, BorrowRecord, BorrowRequest


@admin.register(Book)
class BookAdmin(admin.ModelAdmin):
    list_display = ("title", "author", "total_copies", "available_copies")
    search_fields = ("title", "author")


@admin.register(BorrowRecord)
class BorrowRecordAdmin(admin.ModelAdmin):
    list_display = ("book", "borrower", "borrow_date", "due_date", "returned", "returned_at")
    list_filter = ("returned", "borrow_date", "due_date")
    search_fields = ("book__title", "borrower__username")


@admin.register(BorrowRequest)
class BorrowRequestAdmin(admin.ModelAdmin):
    list_display = ("resource_name", "student_id", "requester", "requested_at", "status")
    list_filter = ("status", "requested_at")
    search_fields = ("resource_name", "student_id", "requester__username", "requester__email")
    list_editable = ("status",)
