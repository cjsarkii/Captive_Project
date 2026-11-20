from django.contrib import admin
from django.urls import path
from packet_test_app import views

urlpatterns = [
    path('admin/', admin.site.urls),

    # 1. 인증 및 가입 관리 (Login_2, Signup_2, SignupApproval_2, LoginPage, SignupPage, AdminApprovalPage)
    path('auth/login/', views.auth_login),
    path('api/auth/login', views.auth_login),
    path('auth/me/', views.auth_me),
    path('api/users/me/password', views.api_change_password),
    path('auth/check-duplicate/', views.auth_check_duplicate),
    path('auth/apply/', views.auth_apply),
    path('auth/pending/', views.auth_pending),
    path('auth/approve/', views.auth_approve),
    path('auth/reject/', views.auth_reject),

    # 2. 사원 관리 및 조직도 (EmployeeManage_2, OrgChartPage)
    path('employees/', views.employees_list),
    path('employees/update/', views.employees_update),
    path('employees/delete/', views.employees_delete),
    path('api/users', views.api_org_chart_users),

    # 3. 차단 정책 및 방화벽 관리 (PolicyManage_2, FirewallRulePage)
    path('policies/blocklist/', views.policies_blocklist),
    path('policies/add/', views.policies_add),
    path('policies/remove/', views.policies_remove),
    path('api/domain/add', views.policies_add),
    path('api/domain/remove', views.policies_remove),
    path('api/admin/firewall/rules', views.api_firewall_rules),

    # 4. 대시보드, SOC 관제, IT 자산 관리 (Dashboard_2, SecurityMonitorPage, AssetIpManagementPage)
    path('dashboard/online/', views.dashboard_online),
    path('dashboard/threats/', views.dashboard_threats),
    path('api/security/logs', views.api_security_logs),
    path('api/admin/assets', views.api_admin_assets),

    # 5. 그룹웨어 위젯, 전자결재, 게시판, 공지사항 (DashboardPage, ApprovalPage, BoardPage, NoticePage)
    path('api/dashboard/summary', views.api_dashboard_summary),
    path('api/approvals/my', views.api_approvals_my),
    path('api/posts', views.api_posts),
    path('api/notices', views.api_posts),
]
