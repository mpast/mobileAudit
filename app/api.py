import os

from app.models import *
from app.serializers import *
from app import analysis
from rest_framework import viewsets, permissions
from rest_framework.parsers import MultiPartParser, FormParser
from rest_framework.decorators import action
from app.worker.tasks import task_create_scan
from rest_framework import viewsets, mixins, status
from django.conf import settings
from django.db.models import Q
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404
from django_filters import rest_framework as filters
from app.access import (
    GUEST_SESSION_HANDSHAKE_MESSAGE,
    can_access_app,
    can_access_scan,
    ensure_guest_session,
    grant_guest_app_access,
    grant_guest_scan_access,
    guest_app_ids,
    guest_scan_ids,
    has_established_guest_session,
)
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response


class GuestAccessAllowed(permissions.BasePermission):
    """Require a login for every request when guest access is off."""

    def has_permission(self, request, view):
        return settings.GUEST_ENABLED or request.user.is_authenticated


class IsAuthenticatedOrGuestCreate(permissions.BasePermission):
    """Allow public creation while leaving unsafe object changes owner-only."""

    def has_permission(self, request, view):
        return request.method in permissions.SAFE_METHODS or request.method == 'POST' or request.user.is_authenticated

class IsUserOrReadOnly(permissions.BasePermission):
    def has_object_permission(self, request, view, obj):
        if request.method in permissions.SAFE_METHODS:
            return True
        return request.user.is_authenticated and obj.user == request.user

class ApplicationViewSet(viewsets.ModelViewSet):
    serializer_class = ApplicationSerializer
    queryset = Application.objects.all()
    permission_classes = (GuestAccessAllowed, IsAuthenticatedOrGuestCreate, IsUserOrReadOnly)

    def get_queryset(self):
        if self.request.user.is_authenticated:
            return Application.objects.filter(
                Q(user=self.request.user) | Q(pk__in=guest_app_ids(self.request))
            )
        return Application.objects.filter(pk__in=guest_app_ids(self.request))
    
    def perform_create(self, serializer):
        if self.request.user.is_authenticated:
            serializer.save(user=self.request.user)
        else:
            app = serializer.save()
            grant_guest_app_access(self.request, app)

class ScanViewSet(viewsets.ModelViewSet):
    serializer_class = ScanSerializer
    queryset = Scan.objects.all()
    permission_classes = (GuestAccessAllowed, IsAuthenticatedOrGuestCreate, IsUserOrReadOnly)
    parser_classes = (MultiPartParser, FormParser)

    def create(self, request, *args, **kwargs):
        if not request.user.is_authenticated and not has_established_guest_session(request):
            ensure_guest_session(request)
            return Response(
                {'detail': GUEST_SESSION_HANDSHAKE_MESSAGE},
                status=status.HTTP_409_CONFLICT,
            )
        return super().create(request, *args, **kwargs)

    @action(detail=True, methods=['GET'], url_path='apk', name='Download APK')
    def download_apk(self, request, pk=None):
        # get_object only finds scans that this user or guest session can access.
        scan = self.get_object()
        try:
            apk = scan.apk.open('rb')
        except (FileNotFoundError, ValueError):
            raise Http404
        response = FileResponse(
            apk,
            as_attachment=True,
            filename=os.path.basename(scan.apk.name),
            content_type='application/vnd.android.package-archive',
        )
        response['X-Content-Type-Options'] = 'nosniff'
        response['Cache-Control'] = 'private, no-store'
        return response

    def get_queryset(self):
        if self.request.user.is_authenticated:
            return Scan.objects.filter(
                Q(user=self.request.user) | Q(pk__in=guest_scan_ids(self.request))
            )
        return Scan.objects.filter(pk__in=guest_scan_ids(self.request))
    
    def perform_create(self, serializer):
        app = serializer.validated_data.get('app')
        if app is not None and not can_access_app(self.request, app):
            raise PermissionDenied('You do not have access to this application.')

        save_kwargs = {'status': 'In progress', 'progress': 1}
        if self.request.user.is_authenticated and (app is None or app.user_id is not None):
            save_kwargs['user'] = self.request.user
        scan = serializer.save(**save_kwargs)
        if scan.user_id is None:
            grant_guest_scan_access(self.request, scan)
        task_id = task_create_scan.delay(scan.id)
        scan.task = task_id.id
        scan.save()

    def perform_update(self, serializer):
        app = serializer.validated_data.get('app')
        if app is not None and not can_access_app(self.request, app):
            raise PermissionDenied('You do not have access to this application.')
        # As when creating a scan, accounts and guest sessions do not share applications.
        if app is not None and app.user_id != serializer.instance.user_id:
            raise PermissionDenied('The scan and the application must have the same owner.')
        serializer.save()

class FindingViewSet(viewsets.ModelViewSet):
    serializer_class = FindingSerializer
    queryset = Finding.objects.all()
    permission_classes = (GuestAccessAllowed, permissions.IsAuthenticatedOrReadOnly, IsUserOrReadOnly)

    def get_queryset(self):
        if self.request.user.is_authenticated:
            return Finding.objects.filter(
                Q(scan__user=self.request.user) | Q(scan_id__in=guest_scan_ids(self.request))
            )
        return Finding.objects.filter(scan_id__in=guest_scan_ids(self.request))

    def get_serializer(self, *args, **kwargs):
        serializer = super().get_serializer(*args, **kwargs)
        item_serializer = getattr(serializer, 'child', serializer)
        scan_field = item_serializer.fields.get('scan')
        if scan_field is not None:
            scan_queryset = Scan.objects.filter(
                pk__in=guest_scan_ids(self.request)
            )
            if self.request.user.is_authenticated:
                scan_queryset = Scan.objects.filter(
                    Q(user=self.request.user) | Q(pk__in=guest_scan_ids(self.request))
                )
            scan_field.queryset = scan_queryset
        return serializer

    def perform_create(self, serializer):
        scan = serializer.validated_data['scan']
        if not can_access_scan(self.request, scan):
            raise PermissionDenied('You do not have access to this scan.')
        serializer.save(user=self.request.user)

    def perform_update(self, serializer):
        scan = serializer.validated_data.get('scan', serializer.instance.scan)
        if not can_access_scan(self.request, scan):
            raise PermissionDenied('You do not have access to this scan.')
        serializer.save()

           
    @action(detail=True, methods=['GET'], name='Get findings for scan')
    def scan(self, request, pk=None):
        if (pk != None):
            scan_queryset = Scan.objects.filter(pk__in=guest_scan_ids(request))
            if request.user.is_authenticated:
                scan_queryset = Scan.objects.filter(
                    Q(user=request.user) | Q(pk__in=guest_scan_ids(request))
                )
            scan = get_object_or_404(scan_queryset, pk=pk)
            queryset = Finding.objects.filter(scan=scan).order_by('id')
        else:
            queryset = Finding.objects.all().order_by('id')
            
        page = self.paginate_queryset(queryset)
        if page is not None:
            serializer = self.get_serializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        serializer = self.get_serializer(queryset, many=True)


class PermissionViewSet(viewsets.ModelViewSet):
    serializer_class = PermissionSerializer
    queryset = Permission.objects.all()
    permission_classes = (GuestAccessAllowed, permissions.IsAuthenticatedOrReadOnly, IsUserOrReadOnly)

    def get_queryset(self):
        if self.request.user.is_authenticated:
            return Permission.objects.filter(
                Q(scan__user=self.request.user) | Q(scan_id__in=guest_scan_ids(self.request))
            )
        return Permission.objects.filter(scan_id__in=guest_scan_ids(self.request))

    def perform_create(self, serializer):
        obj = serializer.save(user=self.request.user)

           
    @action(detail=True, methods=['GET'], name='Get findings for scan')
    def scan(self, request, pk=None):
        if (pk != None):
            scan_queryset = Scan.objects.filter(pk__in=guest_scan_ids(request))
            if request.user.is_authenticated:
                scan_queryset = Scan.objects.filter(
                    Q(user=request.user) | Q(pk__in=guest_scan_ids(request))
                )
            scan = get_object_or_404(scan_queryset, pk=pk)
            queryset = Permission.objects.filter(scan=scan).order_by('id')
        else:
            queryset = Permission.objects.all().order_by('id')
        page = self.paginate_queryset(queryset)
        if page is not None:
            serializer = self.get_serializer(page, many=True)
            return self.get_paginated_response(serializer.data)
        serializer = self.get_serializer(queryset, many=True)
