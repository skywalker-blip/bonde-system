import React, { useEffect, useState } from 'react';
import { Routes, Route, Navigate, useNavigate } from 'react-router-dom';
import { AlertCircle, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import Sidebar from './components/Sidebar';
import Dashboard from './pages/Dashboard';
import Finance from './pages/Finance';
import CbcAcademics from './pages/CbcAcademics';
import Students from './pages/Students';
import Compliance from './pages/Compliance';
import Settings from './pages/Settings';
import { apiFetch, setAuthToken } from './services/apiClient';
import { AuthStatus, User, UserRole } from './types';

interface AuthResponse {
  token: string;
  user: User;
}

const RequireRole: React.FC<{
  userRole: UserRole;
  allowed: UserRole[];
  children: React.ReactNode;
}> = ({ userRole, allowed, children }) => {
  if (!allowed.includes(userRole)) {
    return <Navigate to="/" replace />;
  }
  return <>{children}</>;
};

const App: React.FC = () => {
  const [user, setUser] = useState<User | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [authTab, setAuthTab] = useState<'login' | 'register' | 'claim' | 'passcode'>('login');

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const navigate = useNavigate();

  const fetchAuthStatus = async () => {
    setStatusLoading(true);
    try {
      const status = await apiFetch<AuthStatus>('/api/auth/status');
      setAuthStatus(status);
      if (status.canClaimAdmin) {
        setAuthTab('claim');
      } else if (status.envPasscodeConfigured) {
        setAuthTab('passcode');
      } else {
        setAuthTab('login');
      }
    } catch {
      setAuthError('Unable to reach authentication service.');
    } finally {
      setStatusLoading(false);
    }
  };

  useEffect(() => {
    fetchAuthStatus();
  }, []);

  const handleAuthSuccess = (data: AuthResponse) => {
    setAuthToken(data.token);
    setUser(data.user);
    setPassword('');
    setAuthError(null);
    navigate('/', { replace: true });
  };

  const handleClaimAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setAuthError(null);
    try {
      const data = await apiFetch<AuthResponse>('/api/auth/claim-admin', {
        method: 'POST',
        body: JSON.stringify({ name, email, password }),
      });
      handleAuthSuccess(data);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Unable to claim administrator account.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setAuthError(null);
    try {
      const payload =
        authTab === 'passcode'
          ? { mode: 'admin_passcode', password }
          : { mode: 'password', email, password };
      const data = await apiFetch<AuthResponse>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      handleAuthSuccess(data);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegisterParent = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setAuthError(null);
    try {
      const data = await apiFetch<AuthResponse>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({ name, email, password }),
      });
      handleAuthSuccess(data);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleLogout = async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local session regardless of server response
    }
    setAuthToken(null);
    setUser(null);
    navigate('/', { replace: true });
    fetchAuthStatus();
  };

  if (!user) {
    return (
      <div className="min-h-screen bg-[#F5F5F5] flex items-center justify-center p-4">
        <div className="bg-white p-10 rounded-[2.5rem] shadow-2xl w-full max-w-md border border-gray-100">
          <div className="flex justify-center mb-6">
            <div className="w-20 h-20 bg-sky-blue rounded-3xl flex items-center justify-center text-white font-bold text-4xl shadow-xl shadow-sky-100">
              B
            </div>
          </div>
          <h1 className="text-3xl font-extrabold text-center text-gray-800 mb-1">BONDE SCHOOL</h1>
          <p className="text-center text-gray-400 font-medium mb-8">Management Information System</p>

          {statusLoading ? (
            <div className="py-10 text-center text-sm text-gray-400">Checking security status...</div>
          ) : (
            <>
              <div className="flex gap-2 mb-6 bg-gray-100 p-1 rounded-2xl text-xs font-bold">
                {authStatus?.canClaimAdmin && (
                  <button
                    type="button"
                    onClick={() => {
                      setAuthTab('claim');
                      setAuthError(null);
                    }}
                    className={`flex-1 py-2 rounded-xl transition-all ${
                      authTab === 'claim' ? 'bg-white text-gray-800 shadow-sm' : 'text-gray-500'
                    }`}
                  >
                    Admin Setup
                  </button>
                )}
                {authStatus?.envPasscodeConfigured && (
                  <button
                    type="button"
                    onClick={() => {
                      setAuthTab('passcode');
                      setAuthError(null);
                    }}
                    className={`flex-1 py-2 rounded-xl transition-all ${
                      authTab === 'passcode' ? 'bg-white text-gray-800 shadow-sm' : 'text-gray-500'
                    }`}
                  >
                    Admin Passcode
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    setAuthTab('login');
                    setAuthError(null);
                  }}
                  className={`flex-1 py-2 rounded-xl transition-all ${
                    authTab === 'login' ? 'bg-white text-gray-800 shadow-sm' : 'text-gray-500'
                  }`}
                >
                  Staff & Parent Login
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthTab('register');
                    setAuthError(null);
                  }}
                  className={`flex-1 py-2 rounded-xl transition-all ${
                    authTab === 'register' ? 'bg-white text-gray-800 shadow-sm' : 'text-gray-500'
                  }`}
                >
                  Parent Sign Up
                </button>
              </div>

              {authTab === 'claim' && authStatus?.canClaimAdmin && (
                <form onSubmit={handleClaimAdmin} className="space-y-4">
                  <div className="p-3 rounded-xl bg-sky-50 border border-sky-100 text-sky-800 text-xs flex items-start gap-2">
                    <ShieldCheck size={16} className="shrink-0 mt-0.5" />
                    <span>
                      First-run setup: claim the initial Administrator account to lock portal access.
                    </span>
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Admin Full Name</label>
                    <input
                      type="text"
                      required
                      minLength={2}
                      maxLength={80}
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Bonde Principal"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-sky-blue focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Admin Email</label>
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="admin@bonde.sc.ke"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-sky-blue focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Password</label>
                    <input
                      type="password"
                      required
                      minLength={8}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Min 8 chars, letters + numbers"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-sky-blue focus:outline-none"
                    />
                  </div>
                  {authError && (
                    <div className="p-3 rounded-xl bg-red-50 text-red-700 text-xs flex items-center gap-2">
                      <AlertCircle size={16} className="shrink-0" />
                      <span>{authError}</span>
                    </div>
                  )}
                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full bg-sky-blue text-white py-3.5 rounded-2xl font-bold text-base hover:shadow-lg transition-all disabled:opacity-50"
                  >
                    {submitting ? 'Configuring...' : 'Claim Administrator Account'}
                  </button>
                </form>
              )}

              {authTab === 'passcode' && authStatus?.envPasscodeConfigured && (
                <form onSubmit={handleLogin} className="space-y-4">
                  <div className="p-3 rounded-xl bg-gray-50 border border-gray-100 text-gray-600 text-xs flex items-start gap-2">
                    <Lock size={16} className="shrink-0 mt-0.5" />
                    <span>Enter the configured school administrator passcode.</span>
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Administrator Passcode</label>
                    <input
                      type="password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter admin passcode"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-sky-blue focus:outline-none"
                    />
                  </div>
                  {authError && (
                    <div className="p-3 rounded-xl bg-red-50 text-red-700 text-xs flex items-center gap-2">
                      <AlertCircle size={16} className="shrink-0" />
                      <span>{authError}</span>
                    </div>
                  )}
                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full bg-sky-blue text-white py-3.5 rounded-2xl font-bold text-base hover:shadow-lg transition-all disabled:opacity-50"
                  >
                    {submitting ? 'Verifying...' : 'Administrator Sign In'}
                  </button>
                </form>
              )}

              {authTab === 'login' && (
                <form onSubmit={handleLogin} className="space-y-4">
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Email Address</label>
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="user@bonde.sc.ke"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-sky-blue focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Password</label>
                    <input
                      type="password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter password"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-sky-blue focus:outline-none"
                    />
                  </div>
                  {authError && (
                    <div className="p-3 rounded-xl bg-red-50 text-red-700 text-xs flex items-center gap-2">
                      <AlertCircle size={16} className="shrink-0" />
                      <span>{authError}</span>
                    </div>
                  )}
                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full bg-sky-blue text-white py-3.5 rounded-2xl font-bold text-base hover:shadow-lg transition-all disabled:opacity-50"
                  >
                    {submitting ? 'Signing In...' : 'Sign In'}
                  </button>
                </form>
              )}

              {authTab === 'register' && (
                <form onSubmit={handleRegisterParent} className="space-y-4">
                  <div className="p-3 rounded-xl bg-green-50 border border-green-100 text-green-800 text-xs flex items-start gap-2">
                    <UserPlus size={16} className="shrink-0 mt-0.5" />
                    <span>Creates a verified Parent & Guardian portal account.</span>
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Full Name</label>
                    <input
                      type="text"
                      required
                      minLength={2}
                      maxLength={80}
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Jane Wanjiku"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-kenya-green focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Email Address</label>
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="parent@example.com"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-kenya-green focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-gray-500 uppercase mb-1">Password</label>
                    <input
                      type="password"
                      required
                      minLength={8}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Min 8 chars, letters + numbers"
                      className="w-full px-4 py-3 border border-gray-200 rounded-xl text-sm focus:ring-2 focus:ring-kenya-green focus:outline-none"
                    />
                  </div>
                  {authError && (
                    <div className="p-3 rounded-xl bg-red-50 text-red-700 text-xs flex items-center gap-2">
                      <AlertCircle size={16} className="shrink-0" />
                      <span>{authError}</span>
                    </div>
                  )}
                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full bg-kenya-green text-white py-3.5 rounded-2xl font-bold text-base hover:shadow-lg transition-all disabled:opacity-50"
                  >
                    {submitting ? 'Creating Account...' : 'Create Parent Account'}
                  </button>
                </form>
              )}
            </>
          )}

          <div className="mt-8 pt-6 border-t border-gray-50 text-center">
            <p className="text-xs text-gray-400 flex items-center justify-center gap-2">
              <span className="w-1.5 h-1.5 bg-green-500 rounded-full animate-pulse"></span>
              Bonde School Private Cloud v1.0.4
            </p>
            <p className="mt-2 text-[10px] text-gray-300 uppercase tracking-widest font-bold">
              © 2026 BONDE SCHOOL SYSTEM. ALL RIGHTS RESERVED.
            </p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-[#F5F5F5]">
      <Sidebar user={user} onLogout={handleLogout} />
      <main className="flex-1 ml-64 min-h-screen">
        <Routes>
          <Route path="/" element={<Dashboard user={user} />} />
          <Route
            path="/finance"
            element={
              <RequireRole userRole={user.role} allowed={[UserRole.ADMIN]}>
                <Finance />
              </RequireRole>
            }
          />
          <Route path="/academics" element={<CbcAcademics role={user.role} />} />
          <Route
            path="/students"
            element={
              <RequireRole userRole={user.role} allowed={[UserRole.ADMIN, UserRole.TEACHER]}>
                <Students />
              </RequireRole>
            }
          />
          <Route
            path="/library"
            element={
              <div className="p-8">
                <h1 className="text-2xl font-bold text-gray-800">Bonde Library</h1>
                <p className="text-gray-500">CBC-Aligned Catalog & Inventory Management.</p>
              </div>
            }
          />
          <Route
            path="/compliance"
            element={
              <RequireRole userRole={user.role} allowed={[UserRole.ADMIN]}>
                <Compliance />
              </RequireRole>
            }
          />
          <Route
            path="/settings"
            element={
              <RequireRole userRole={user.role} allowed={[UserRole.ADMIN]}>
                <Settings />
              </RequireRole>
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  );
};

export default App;