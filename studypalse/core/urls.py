from django.contrib.auth import views as auth_views
from django.views.generic import TemplateView
from django.urls import path
from . import views

urlpatterns = [
    path("", views.index, name="index"),
    path(
        "login/",
        views.StudyPulseLoginView.as_view(),
        name="login",
    ),
    path("signup/", views.signup, name="signup"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path(
        "logged-out/",
        TemplateView.as_view(template_name="core/logout.html"),
        name="logout_done",
    ),
    path("borrow-requests/", views.submit_borrow_request, name="submit_borrow_request"),
    path("books/borrow/", views.borrow_book, name="borrow_selected_book"),
    path("books/<int:book_id>/borrow/", views.borrow_book, name="borrow_book"),
    path(
        "borrowings/<int:borrow_record_id>/return/",
        views.return_book,
        name="return_book",
    ),
]