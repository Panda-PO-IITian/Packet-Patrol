import React, { useState } from 'react';
import { Navigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Users,
  UserPlus,
  Trash2,
  CheckCircle2,
  AlertCircle,
  ShieldAlert,
} from 'lucide-react';
import {
  fetchUsers,
  provisionOperator,
  deactivateOperator,
} from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { UserRole, User } from '../types';

export const UserManagementView: React.FC = () => {
  const queryClient = useQueryClient();
  const { user: currentUser, isLead } = useAuth();
  const toast = useToast();

  // Guard: Lead-only access. Redirect non-leads to dashboard.
  if (!isLead) {
    return <Navigate to="/dashboard" replace />;
  }

  // Lead-only User Management query
  const { data: operators, isLoading: isLoadingUsers } = useQuery({
    queryKey: ['users'],
    queryFn: fetchUsers,
    enabled: isLead,
  });

  // Provisioning form state
  const [showProvisionForm, setShowProvisionForm] = useState(false);
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<UserRole>('ANALYST');
  const [tempPassword, setTempPassword] = useState('');
  const [confirmTempPassword, setConfirmTempPassword] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [formSuccess, setFormSuccess] = useState<string | null>(null);
  const [userToDeactivate, setUserToDeactivate] = useState<User | null>(null);

  const provisionMutation = useMutation({
    mutationFn: provisionOperator,
    onSuccess: (newUser) => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
      setFormSuccess(`Operator account '${newUser.full_name}' (@${newUser.username}) created successfully.`);
      setFormError(null);
      setFullName('');
      setUsername('');
      setEmail('');
      setRole('ANALYST');
      setTempPassword('');
      setConfirmTempPassword('');
      setShowProvisionForm(false);
    },
    onError: (err: any) => {
      setFormError(err.message || 'Failed to create user account.');
    },
  });

  const deactivateMutation = useMutation({
    mutationFn: deactivateOperator,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
    },
    onError: (err: any) => {
      toast.error('Deactivation Failed', err.message || 'Unknown error');
    },
  });

  const handleProvisionSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!fullName.trim() || !username.trim() || !email.trim()) {
      setFormError('Please complete full name, username, and corporate email.');
      return;
    }
    if (!tempPassword.trim() || tempPassword.length < 12 || tempPassword.length > 256) {
      setFormError('Enter a temporary password with 12 to 256 characters.');
      return;
    }
    if (tempPassword !== confirmTempPassword) {
      setFormError('Temporary password and confirmation do not match.');
      return;
    }
    setFormError(null);
    setFormSuccess(null);
    provisionMutation.mutate({
      full_name: fullName.trim(),
      username: username.trim().toLowerCase(),
      email: email.trim().toLowerCase(),
      role,
      password: tempPassword,
    });
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto font-sans">
      {/* Header Banner */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-6 shadow-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-purple-50 border border-purple-200 text-purple-700 text-xs font-mono font-bold tracking-wide mb-2 shadow-2xs">
              <span className="w-2 h-2 rounded-full bg-purple-600 animate-pulse"></span>
              <span>ACCESS GOVERNANCE &amp; RBAC</span>
              <span className="text-slate-300">|</span>
              <span>NIST SP 800-53 AC-2</span>
            </div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight flex items-center gap-2.5">
              <Users className="w-6 h-6 text-purple-600" />
              <span>User Management &amp; Access Governance</span>
            </h1>
            <p className="text-xs text-slate-500 font-sans mt-1 max-w-3xl leading-relaxed">
              Role-Based Access Control and user account administration restricted to Security Leads. Manage analyst workspaces and platform oversight privileges.
            </p>
          </div>


          <div className="flex items-center gap-2 text-xs font-mono shrink-0">
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-purple-50 text-purple-700 border border-purple-200 font-semibold shadow-2xs">
              <ShieldAlert className="w-3.5 h-3.5 text-purple-600" />
              <span>LEAD AUTHORIZATION REQUIRED</span>
            </span>
          </div>
        </div>
      </div>

      {/* User Directory & Provisioning Card */}
      <div className="bg-white rounded-2xl border border-slate-200/80 p-6 shadow-xs space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-100">
          <div>
            <div className="flex items-center space-x-2 text-purple-700 font-bold text-sm">
              <Users className="w-5 h-5" />
              <span>Operator Directory &amp; Permissions</span>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-100 text-purple-800 border border-purple-200">
                {operators ? `${operators.length} Operators` : 'Loading...'}
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-1">
              Active security personnel accounts, credential states, and workspace scopes.
            </p>
          </div>

          <button
            onClick={() => {
              setShowProvisionForm(!showProvisionForm);
              setFormError(null);
              setFormSuccess(null);
            }}
            className="inline-flex items-center space-x-2 px-3.5 py-2 bg-purple-600 hover:bg-purple-700 text-white rounded-xl text-xs font-semibold transition-all shrink-0 shadow-xs active:scale-95 cursor-pointer"
          >
            <UserPlus className="w-4 h-4" />
            <span>{showProvisionForm ? 'CANCEL' : 'ADD USER'}</span>
          </button>

        </div>

        {/* Success Banner */}
        {formSuccess && (
          <div className="p-3.5 bg-emerald-50 border border-emerald-200 rounded-xl text-emerald-800 text-xs flex items-center space-x-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
            <span>{formSuccess}</span>
          </div>
        )}

        {/* Provisioning Form */}
        {showProvisionForm && (
          <form
            onSubmit={handleProvisionSubmit}
            className="p-5 bg-purple-50/40 border border-purple-200 rounded-xl space-y-4 animate-enter-1"
          >
            <div className="text-xs font-bold text-purple-900 uppercase font-mono tracking-wider flex items-center space-x-2">
              <UserPlus className="w-4 h-4 text-purple-600" />
              <span>Create User Account</span>
            </div>


            {formError && (
              <div className="p-3 bg-rose-50 border border-rose-200 rounded-xl text-rose-800 text-xs flex items-center space-x-2">
                <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
                <span>{formError}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-[11px] font-medium text-slate-700 uppercase tracking-wider mb-1">
                  Full Name
                </label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="e.g. Rachel Torres"
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-purple-500/20 focus:border-purple-500"
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-slate-700 uppercase tracking-wider mb-1">
                  Username / Operator ID
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="e.g. rachel.torres"
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-purple-500/20 focus:border-purple-500 font-mono"
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-slate-700 uppercase tracking-wider mb-1">
                  Corporate Email
                </label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="e.g. rachel.torres@enterprise.internal"
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-purple-500/20 focus:border-purple-500 font-mono"
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-slate-700 uppercase tracking-wider mb-1">
                  Assigned Security Role
                </label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value as UserRole)}
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-purple-500/20 focus:border-purple-500 font-semibold"
                >
                  <option value="ANALYST">Security Analyst (Workspace Isolation)</option>
                  <option value="LEAD">SOC Lead (Global Oversight &amp; Approval)</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-medium text-slate-700 uppercase tracking-wider mb-1">
                  Temporary Password
                </label>
                <input
                  type="password"
                  value={tempPassword}
                  onChange={(e) => setTempPassword(e.target.value)}
                  required minLength={12} maxLength={256} autoComplete="new-password"
                  placeholder="12 to 256 characters"
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-purple-500/20 focus:border-purple-500"
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-slate-700 uppercase tracking-wider mb-1">
                  Confirm Temporary Password
                </label>
                <input
                  type="password"
                  value={confirmTempPassword}
                  onChange={(e) => setConfirmTempPassword(e.target.value)}
                  required maxLength={256} autoComplete="new-password"
                  placeholder="Re-enter temporary password"
                  className="w-full px-3 py-2 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-purple-500/20 focus:border-purple-500"
                />
              </div>
            </div>

            <p className="text-xs text-slate-700">New operators must change their temporary password at first sign-in.</p>

            <div className="flex justify-end space-x-2 pt-2 border-t border-purple-200">
              <button
                type="button"
                onClick={() => setShowProvisionForm(false)}
                className="px-3.5 py-1.5 bg-slate-200 hover:bg-slate-300 text-slate-700 rounded-xl text-xs font-semibold"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={provisionMutation.isPending}
                className="px-4 py-1.5 bg-purple-600 hover:bg-purple-700 text-white rounded-xl text-xs font-semibold disabled:opacity-50 transition-colors shadow-xs cursor-pointer"
              >
                {provisionMutation.isPending ? 'Creating...' : 'Create User Account'}
              </button>
            </div>
          </form>
        )}

        {/* Directory of Operators */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[10px] font-mono uppercase tracking-wider text-slate-600 bg-slate-50/50">
                <th className="py-2.5 px-3">Operator Name</th>
                <th className="py-2.5 px-3">Username</th>
                <th className="py-2.5 px-3">Corporate Email</th>
                <th className="py-2.5 px-3">Security Role</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-sans">
              {isLoadingUsers ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-400 font-mono">
                    Loading user directory...
                  </td>
                </tr>
              ) : (
                operators?.map((op) => {
                  const isSelf = currentUser?.username === op.username;

                  return (
                    <tr key={op.id} className="hover:bg-slate-50/80 transition-colors">
                      <td className="py-3 px-3 font-semibold text-slate-900 flex items-center space-x-2">
                        <div
                          className={`w-2 h-2 rounded-full ${
                            op.role === 'LEAD' ? 'bg-purple-600' : 'bg-blue-600'
                          }`}
                        />
                        <span>{op.full_name}</span>
                        {isSelf && (
                          <span className="text-[10px] text-purple-700 font-mono font-bold bg-purple-50 px-1.5 py-0.2 rounded border border-purple-200">
                            (You)
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-700">@{op.username}</td>
                      <td className="py-3 px-3 text-slate-600 font-mono text-[11px]">{op.email}</td>
                      <td className="py-3 px-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                            op.role === 'LEAD'
                              ? 'bg-purple-50 text-purple-700 border-purple-200'
                              : 'bg-blue-50 text-blue-700 border-blue-200'
                          }`}
                        >
                          {op.role}
                        </span>
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`text-[10px] font-mono font-semibold flex items-center space-x-1 ${
                            op.is_active !== false ? 'text-emerald-700' : 'text-slate-500'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              op.is_active !== false ? 'bg-emerald-500' : 'bg-slate-400'
                            }`}
                          />
                          <span>{op.is_active !== false ? 'ACTIVE' : 'INACTIVE'}</span>
                        </span>
                      </td>

                      <td className="py-3 px-3 text-right">
                        {isSelf ? (
                          <button
                            disabled
                            className="text-slate-300 p-1 rounded cursor-not-allowed"
                            title="Leads cannot deactivate their own account"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        ) : (
                          <button
                            onClick={() => setUserToDeactivate(op)}
                            disabled={deactivateMutation.isPending}
                            className="text-slate-400 hover:text-rose-600 p-1 rounded transition-colors"
                            title={`Deactivate user @${op.username}`}
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Deactivate User Confirm Dialog */}
      <ConfirmDialog
        isOpen={!!userToDeactivate}
        title="Deactivate User"
        meta={userToDeactivate ? `@${userToDeactivate.username} • ${userToDeactivate.role}` : undefined}
        message={
          userToDeactivate
            ? `Deactivate @${userToDeactivate.username}? The account will no longer be active.`
            : ''
        }
        confirmLabel="Deactivate User"
        cancelLabel="Cancel"
        variant="danger"
        isLoading={deactivateMutation.isPending}
        onConfirm={async () => {
          if (userToDeactivate) {
            await deactivateMutation.mutateAsync(userToDeactivate.id);
            setUserToDeactivate(null);
          }
        }}
        onCancel={() => setUserToDeactivate(null)}
      />
    </div>
  );
};

export default UserManagementView;
