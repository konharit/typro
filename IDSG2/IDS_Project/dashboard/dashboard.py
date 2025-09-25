from flask import Blueprint, render_template, request, jsonify, redirect
dashboard_bp = Blueprint('dashboard', __name__)

from flask_login import login_required, current_user

@dashboard_bp.route('/dashboard')
@login_required
def dashboard_home():
    if not hasattr(current_user, 'role') or current_user.role != 'admin':
        return redirect('/')
    # ... dashboard logic, graphs, user management ...
    return render_template('dashboard.html')
