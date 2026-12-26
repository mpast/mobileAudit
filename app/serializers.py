from django.urls import reverse
from rest_framework import serializers
from app.models import *


class ScanSerializer(serializers.ModelSerializer):
    class Meta:   
        model = Scan
        exclude = ('guest_session_fingerprint',)
        read_only_fields = ('id', 'created_on', 'updated_on', 'user', 'status', 'progress', 'apk_name', 'findings', 'file_size', 'md5', 'sha1', 'sha256', 'package', 'icon', 'version_code', 'version_name', 'min_sdk_version', 'max_sdk_version', 'target_sdk_version', 'effective_target_sdk_version' ,'manifest')

    def to_representation(self, instance):
        data = super().to_representation(instance)
        if data.get('apk'):
            # Uploaded files are not public: link to the download that checks access.
            # A relative link, because behind nginx Django does not know the public host.
            data['apk'] = reverse('scan-download-apk', kwargs={'pk': instance.pk})
        return data


class ApplicationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Application
        fields = '__all__'
        read_only_fields = ('id', 'created_on', 'updated_on', 'user')


class FindingSerializer(serializers.ModelSerializer):
    class Meta:   
        model = Finding
        fields = '__all__'
        read_only_fields = ('id', 'created_on', 'updated_on', 'user')

class PermissionSerializer(serializers.ModelSerializer):
    severity = serializers.CharField(
            source='get_severity_display'
        )
    class Meta:   
        model = Permission
        fields = ('id', 'severity', 'permission')
        read_only_fields = ('id', 'created_on', 'updated_on') 
        depth = 2       


class PermissionTypeSerializer(serializers.ModelSerializer):
    class Meta:   
        model = PermissionType
        fields = '__all__'
        read_only_fields = ('id', 'created_on', 'updated_on')
