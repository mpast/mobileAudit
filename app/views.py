from django.shortcuts import get_object_or_404, render, redirect
from django.core.files.storage import FileSystemStorage
from django.urls import reverse
from django.contrib import messages
from django.contrib.auth import login, logout, authenticate
from django.contrib.auth.models import User
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import redirect_to_login
from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Q
from django.http import Http404, HttpResponse
from django.template.loader import render_to_string
from weasyprint import HTML
import requests, logging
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
from app.forms import GuestScanForm, ScanForm, ApplicationForm, FindingForm, SignUpForm, ProfileForm
from app import analysis
from app.models import *
from app.worker.tasks import scan_state as get_scan_state, task_create_scan
from app.integration import get_report_virus_total

logger = logging.getLogger('app')


def _accessible_scans(request):
    guest_ids = guest_scan_ids(request)
    if request.user.is_authenticated:
        return Scan.objects.filter(Q(user=request.user) | Q(pk__in=guest_ids))
    return Scan.objects.filter(pk__in=guest_ids)


def _get_accessible_scan_or_404(request, scan_id):
    scan = get_object_or_404(Scan, pk=scan_id)
    if not can_access_scan(request, scan):
        raise Http404
    return scan


def _get_accessible_finding_or_404(request, finding_id):
    finding = get_object_or_404(Finding.objects.select_related('scan'), pk=finding_id)
    if not can_access_scan(request, finding.scan):
        raise Http404
    return finding

def user_register(request):
    if not settings.REGISTRATION_ENABLED:
        raise Http404
    form = SignUpForm(request.POST or None)
    if request.method == "POST":
        if form.is_valid():
            user = form.save()
            user.refresh_from_db()
            user.profile.first_name = form.cleaned_data.get('first_name')
            user.profile.last_name = form.cleaned_data.get('last_name')
            user.profile.email = form.cleaned_data.get('email')
            user.save()
            username = form.cleaned_data.get('username')
            password = form.cleaned_data.get('password1')
            user = authenticate(username=username, password=password)
            login(request, user)
            return redirect('home')
    return render(request, 'register.html', {
        'form': form,
    })

def user_login(request):
    form = AuthenticationForm()
    if request.method == "POST":
        form = AuthenticationForm(data=request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            password = form.cleaned_data['password']
            user = authenticate(username=username, password=password)
            if user is not None:
                login(request, user)
                return redirect('home')

    return render(request, "login.html", {
        'form': form,
    })

@login_required
def user_logout(request):
    if (request.method == "POST"):
        logout(request)
    return redirect('home')

@login_required
def user_profile(request):
    if request.method == "POST":
        form = ProfileForm(request.POST)
        if form.is_valid():
            user = request.user
            user.profile.first_name = form.cleaned_data.get('first_name')
            user.profile.last_name = form.cleaned_data.get('last_name')
            user.profile.email = form.cleaned_data.get('email')
            user.save()
            messages.success(request, 'Form submission successful')
    else:
        form = ProfileForm(instance=request.user.profile)
    return render(request, 'profile.html', {
        'form': form,
    })

def home(request):
    if request.user.is_authenticated:
        apps = Application.objects.filter(user=request.user).order_by('id')
        scans = Scan.objects.filter(user=request.user).order_by('id')
    else:
        apps = Application.objects.filter(pk__in=guest_app_ids(request)).order_by('id')
        scans = Scan.objects.filter(pk__in=guest_scan_ids(request)).order_by('id')
    scans_data = {}
    for scan in scans:
        scans_data[scan.id] = {
            'findings': get_findings_by_severity(scan.id),
            'antivirus' : ''
        }
        try:
            scans_data[scan.id]['antivirus'] = VirusTotalScan.objects.filter(scan=scan.id).latest('created_on')
        except Exception as e:
            logger.debug(e)

    return render(request, 'home.html', {
        'apps': apps,
        'scans': scans,
        'patterns': Pattern.objects.all(),
        'scans_data': scans_data,
        'settings': settings,
    })

def order_findings_by_categories(findings):
    finding_list = {}
    for finding in findings:
        if (finding.type):
            category_id = finding.type.id
        else:
            category_id = 1
        if not category_id in finding_list.keys():
            finding_list[category_id] = []
        finding_list[category_id].append(finding)
    return finding_list

def get_findings_by_severity(scan_id):
    return {
        'Critical': Finding.objects.filter(scan=scan_id, severity=Severity.CR).count(),
        'High': Finding.objects.filter(scan=scan_id, severity=Severity.HI).count(),
        'Medium': Finding.objects.filter(scan=scan_id, severity=Severity.ME).count(),
        'Low': Finding.objects.filter(scan=scan_id, severity=Severity.LO).count(),
        'None': Finding.objects.filter(scan=scan_id, severity=Severity.NO).count(),
    }


def get_components_intents(scan_id):
    components = Component.objects.filter(scan=scan_id)
    components_intents = list()
    for component in components:
        intents = IntentFilter.objects.filter(component=component)
        components_intents.append((component, intents))
    return components_intents

def scan(request, id):
    scan = get_object_or_404(Scan, pk=id)
    if not can_access_scan(request, scan):
        raise Http404
    certificates = Certificate.objects.filter(scan=id).order_by('id')
    permissions = Permission.objects.filter(scan=id).order_by('id')
    activities = Activity.objects.filter(scan=id).order_by('id')
    components_intents = get_components_intents(id)
    strings = String.objects.filter(scan=id).order_by('type')
    findings = Finding.objects.filter(scan=id).exclude(severity=Severity.NO).order_by('id')
    findings_by_category = order_findings_by_categories(findings)
    database = DatabaseInfo.objects.filter(scan=scan)
    files = File.objects.filter(scan=scan)
    findings_by_severity = get_findings_by_severity(id)
    best_practices = Finding.objects.filter(scan=id, severity=Severity.NO).order_by('id')
    all_practices = Pattern.objects.filter(default_severity=Severity.NO).order_by('id')
    try:
        antivirus_scan = VirusTotalScan.objects.filter(scan=scan).latest('created_on')
        antivirus = Antivirus.objects.filter(virus_scan=antivirus_scan).order_by('id')
    except Exception:
        antivirus_scan = False
        antivirus = False
    return render(request, 'scan.html', {
        'scan' : scan,
        'guest_scan': scan.user_id is None,
        'permissions': permissions,
        'findings': findings,
        'certificates': certificates,
        'categories': Pattern.objects.all().order_by('id'),
        'findings_ordered': findings_by_category,
        'findings_by_severity': findings_by_severity,
        'all_practices': all_practices,
        'best_practices': best_practices,
        'activities': activities,
        'components_intents': components_intents,
        'files': files,
        'strings' : strings,
        'database': database,
        'antivirus_scan': antivirus_scan,
        'antivirus': antivirus,
        'settings': settings,
    })

def create_scan(request, app_id = ''):
    if not request.user.is_authenticated:
        if request.method == 'POST' and not has_established_guest_session(request):
            ensure_guest_session(request)
            form = GuestScanForm(request.POST, request.FILES)
            form.add_error(None, GUEST_SESSION_HANDSHAKE_MESSAGE)
            return render(
                request,
                'create_scan.html',
                {'form': form, 'guest_scan': True},
                status=409,
            )
        ensure_guest_session(request)

    app = None
    if app_id:
        app = get_object_or_404(Application, pk=app_id)
        if not can_access_app(request, app):
            raise Http404
    if request.method == 'POST':
        form_class = ScanForm if request.user.is_authenticated else GuestScanForm
        form_kwargs = {}
        if form_class is ScanForm:
            form_kwargs['request'] = request
        form = form_class(request.POST, request.FILES, **form_kwargs)
        if form.is_valid():
            scan = form.save(commit=False)
            if app is not None:
                scan.app = app
            if scan.app_id is not None and not can_access_app(request, scan.app):
                raise Http404
            # Scans attached to a guest app stay session-owned even if the
            # browser signs in after creating that app.
            if request.user.is_authenticated and (
                scan.app_id is None or scan.app.user_id is not None
            ):
                scan.user = request.user
            scan.status = 'In Progress'
            scan.progress = 1
            scan.save()
            if scan.user_id is None:
                grant_guest_scan_access(request, scan)
            task_id = task_create_scan.delay(scan.id)
            scan.task = task_id.id
            scan.save()
            messages.success(request, 'Form submission successful')
            return redirect(reverse('scan', kwargs={"id": scan.id}))
    else:
        form_class = ScanForm if request.user.is_authenticated else GuestScanForm
        form_kwargs = {}
        if form_class is ScanForm:
            form_kwargs['request'] = request
        if (app_id == ''):
            form = form_class(**form_kwargs)
        else:
            form = form_class(initial={'app': app}, **form_kwargs)
    if (settings.DEFECTDOJO_ENABLED == False) and 'defectdojo_id' in form.fields:
        form.fields.pop('defectdojo_id')
    return render(request, 'create_scan.html', {
        'form': form,
        'guest_scan': not request.user.is_authenticated,
    })


def scan_state(request, id):
    scan = get_object_or_404(Scan, pk=id)
    if not can_access_scan(request, scan):
        raise Http404
    return get_scan_state(request, id)
@login_required
def delete_scan(request, scan_id=''):
    if request.method == 'POST':
        scan = Scan.objects.get(pk=scan_id)
        if (scan.user == request.user):
            scan.delete()
            messages.success(request, 'Removed successfully')
            return redirect('home')
    messages.warning(request, 'Removed successfully')
    return redirect('home')

def app(request, id):
    app = get_object_or_404(Application, pk=id)
    if not can_access_app(request, app):
        raise Http404
    scans = Scan.objects.filter(app=app.id)
    if app.user_id is None:
        scans = scans.filter(user__isnull=True, pk__in=guest_scan_ids(request))
    scans = scans.order_by('id')
    scans_data = {}
    chart_labels = []
    chart_data = []
    for scan in scans:
        scans_data[scan.id] = {
            'findings': get_findings_by_severity(scan.id),
            'antivirus' : ''
        }
        chart_labels.append("Scan #" + str(scan.id) + " - " + scan.description)
        chart_data.append(scan.findings)
        try:
            scans_data[scan.id]['antivirus'] = VirusTotalScan.objects.filter(scan=scan.id).latest('created_on')
        except Exception as e:
            logger.error(e)
    return render(request, 'app.html', {
        'app': app,
        'scans': scans,
        'scans_data': scans_data,
        'chart_data': chart_data,
        'chart_labels': chart_labels,
        'settings': settings,
    })

def create_app(request):
    if request.method == 'POST':
        form = ApplicationForm(request.POST)
        if form.is_valid():
            obj = form.save(commit=False)
            if request.user.is_authenticated:
                obj.user = request.user
            obj.save()
            if not request.user.is_authenticated:
                grant_guest_app_access(request, obj)
            return redirect(reverse('create_scan', kwargs={"app_id": obj.id}))
    else:
        form = ApplicationForm()
    return render(request, 'create_app.html', {
        'form': form,
        'guest_app': not request.user.is_authenticated,
    })

def findings(request, scan_id=''):
    findings = []
    scan = ''
    if request.method == 'POST':
        delete = request.POST.get("delete_findings", "")
        edit = request.POST.get("edit_findings", "")
        view = request.POST.get("view_findings", "")
        status = request.POST.get("status", "")
        severity = request.POST.get("severity", "")
        push_dojo = request.POST.get("push_dojo", "")
        if delete and (edit or push_dojo):
            return HttpResponse(status=400)
        scan = request.POST.get("scan", "")
        requested_scan = None
        if scan:
            requested_scan = _get_accessible_scan_or_404(request, scan)
        if (delete or edit or push_dojo) and requested_scan is None:
            raise Http404
        selected_findings = []
        for finding_id in request.POST:
            try:
                finding_id = int(finding_id)
            except (TypeError, ValueError):
                continue
            finding = _get_accessible_finding_or_404(request, finding_id)
            if requested_scan is not None and finding.scan_id != requested_scan.id:
                raise Http404
            selected_findings.append(finding)

        if delete:
            with transaction.atomic():
                locked_scan = Scan.objects.select_for_update().get(pk=requested_scan.pk)
                Finding.objects.filter(
                    scan=locked_scan,
                    pk__in=[finding.pk for finding in selected_findings],
                ).delete()
                locked_scan.findings = Finding.objects.filter(scan=locked_scan).count()
                locked_scan.save(update_fields=['findings'])
            return redirect(reverse('scan', kwargs={"id": scan}))

        ok = False
        for selected_finding in selected_findings:
            if edit:
                if status:
                    selected_finding.status = status
                if severity:
                    selected_finding.severity = severity
                selected_finding.save()
                ok = True
            findings.append(selected_finding)
            if push_dojo and settings.DEFECTDOJO_ENABLED:
                analysis.create_finding_on_dojo(selected_finding)
        if (edit and ok):
            messages.success(request, 'Edited successfully')
    else:
        if (scan_id):
            _get_accessible_scan_or_404(request, scan_id)
            scan = scan_id
            findings = Finding.objects.filter(scan=scan_id).exclude(severity=Severity.NO).order_by('id')
        else:
            if not request.user.is_authenticated:
                return redirect_to_login(request.get_full_path())
            findings = Finding.objects.filter(scan__in=_accessible_scans(request)).exclude(
                severity=Severity.NO
            ).order_by('id')
    return render(request, 'findings.html', {
        'findings': findings,
        'scan': scan,
        'settings': settings,
    })

def finding(request, id):
    finding = _get_accessible_finding_or_404(request, id)
    return render(request, 'finding.html', {
        'finding': finding,
        'settings': settings,
    })

@login_required
def create_finding(request, scan_id = ''):
    if request.method == 'POST':
        posted_scan_id = request.POST.get('scan')
        if posted_scan_id:
            _get_accessible_scan_or_404(request, posted_scan_id)
        form = FindingForm(request.POST)
        form.fields['scan'].queryset = _accessible_scans(request)
        if form.is_valid():
            obj = form.save(commit=False)
            _get_accessible_scan_or_404(request, obj.scan_id)
            obj.user = request.user
            form_saved = obj.save()
            scan = obj.scan
            scan.findings = int(scan.findings) + 1
            scan.save()
            messages.success(request, 'Form submission successful')
            return render(request, 'create_finding.html', {
                'form': form,
                'finding': obj.id
            })
    else:
        if (scan_id == ''):
            form = FindingForm()
        else:
            scan = _get_accessible_scan_or_404(request, scan_id)
            form = FindingForm(initial={'scan': scan})
        form.fields['scan'].queryset = _accessible_scans(request)
    return render(request, 'create_finding.html', {
        'form': form,
    })

@login_required
def edit_finding(request, id):
    finding = _get_accessible_finding_or_404(request, id)
    if request.method == 'POST':
        posted_scan_id = request.POST.get('scan')
        if posted_scan_id:
            _get_accessible_scan_or_404(request, posted_scan_id)
        form = FindingForm(request.POST, instance=finding)
        form.fields['scan'].queryset = _accessible_scans(request)
        if form.is_valid():
            obj = form.save(commit=False)
            _get_accessible_scan_or_404(request, obj.scan_id)
            obj.user = request.user
            form_saved = obj.save()
            messages.success(request, 'Form submission successful')
    else:
        form = FindingForm(instance=finding, initial={'status': finding.status, 'severity': finding.severity})
        form.fields['scan'].queryset = _accessible_scans(request)
    return render(request, 'edit_finding.html', {
        'form': form,
        'finding': id,
    })

def finding_view_file(request, id):
    finding = _get_accessible_finding_or_404(request, id)
    lines = analysis.get_lines(finding)
    return render(request, 'file.html', {
        'lines': lines,
        'finding': finding.line_number,
    })

def view_file(request, id):
    f = get_object_or_404(File.objects.select_related('scan'), pk=id)
    if not can_access_scan(request, f.scan):
        raise Http404
    lines = analysis.get_lines(path=f.path)
    return render(request, 'file.html', {
        'lines': lines,
    })

@login_required
def patterns(request):
    if request.method == 'POST':
        # Rules are shared by every user, so only administrators can change them.
        if not request.user.is_staff:
            raise PermissionDenied
        status = request.POST.get("status", "")
        patterns = request.POST.items()
        for pattern, value in patterns:
            try:
                pattern = int(pattern)
                if isinstance(pattern, int):
                    p = Pattern.objects.get(pk=pattern)
                    if (status == 'active'):
                        p.active = True
                    elif (status == 'inactive'):
                        p.active = False
                    p.save()
            except Exception as e:
                logger.error(e)
    patterns = Pattern.objects.all()
    return render(request, 'patterns.html', {
        'patterns': patterns,
    })

@login_required
def permissions(request):
    permissions = PermissionType.objects.all()
    return render(request, 'permissions.html', {
        'permissions': permissions,
    })

MALWARE_PAGE_ROWS = 500

@login_required
def malware(request):
    # The table holds the downloaded domain lists (over a million rows), so the page
    # shows a capped, searchable slice instead of every row.
    query = request.GET.get('q', '').strip().lower()
    malwares = Malware.objects.order_by('-id')
    if query:
        malwares = malwares.filter(url__contains=query)
    return render(request, 'malware.html', {
        'malwares': malwares[:MALWARE_PAGE_ROWS],
        'query': query,
        'total': malwares.count(),
        'page_rows': MALWARE_PAGE_ROWS,
    })

@login_required
def update_virustotal(request, scan_id):
    scan = get_object_or_404(Scan, pk=scan_id)
    if not can_access_scan(request, scan):
        raise Http404
    get_report_virus_total(scan, scan.sha256)
    return redirect(reverse('scan', kwargs={"id": scan_id}))

def append_pdf(pdf, output):
    [output.addPage(pdf.getPage(page_num)) for page_num in range(pdf.numPages)]

@login_required
def export(request, id):
    scan = get_object_or_404(Scan, pk=id)
    if not can_access_scan(request, scan):
        raise Http404
    certificates = Certificate.objects.filter(scan=id)
    permissions = Permission.objects.filter(scan=id)
    activities = Activity.objects.filter(scan=id)
    components_intents = get_components_intents(id)
    strings = String.objects.filter(scan=id).order_by('type')
    findings = Finding.objects.filter(scan=id).exclude(severity=Severity.NO).order_by('id')
    findings_by_category = order_findings_by_categories(findings)
    database = DatabaseInfo.objects.filter(scan=scan)
    files = File.objects.filter(scan=scan)
    findings_by_severity = get_findings_by_severity(id)
    best_practices = Finding.objects.filter(scan=id, severity=Severity.NO)
    all_practices = Pattern.objects.filter(default_severity=Severity.NO)
    try:
        antivirus_scan = VirusTotalScan.objects.filter(scan=scan).latest('created_on')
        antivirus = Antivirus.objects.filter(virus_scan=antivirus_scan)
    except Exception:
        antivirus_scan = False
        antivirus = False
    c = {
        'scan' : scan,
        'permissions': permissions,
        'findings': findings,
        'certificates': certificates,
        'categories': Pattern.objects.all(),
        'findings_ordered': findings_by_category,
        'findings_by_severity': findings_by_severity,
        'all_practices': all_practices,
        'best_practices': best_practices,
        'activities': activities,
        'components_intents': components_intents,
        'files': files,
        'strings' : strings,
        'database': database,
        'antivirus_scan': antivirus_scan,
        'antivirus': antivirus,
        'settings': settings,
    }

    html = render_to_string('export.html', c, request=request)
    pdf = HTML(string=html, base_url=request.build_absolute_uri('/')).write_pdf()

    response = HttpResponse(pdf, content_type='application/pdf')
    response['Content-Disposition'] = 'attachment; filename="scan.pdf"'
    return response
