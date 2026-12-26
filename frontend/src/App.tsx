import { portfolio } from './lib/portfolio';
import React, { useState } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Header } from './components/Header';
import { Sidebar } from './components/Sidebar';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import { Landing } from './pages/Landing';
import { LiveDemo } from './pages/LiveDemo';
import { Dashboard } from './pages/Dashboard';
import { IncidentsList } from './pages/IncidentsList';
import { IncidentView } from './pages/IncidentView';
import { KnowledgeView } from './pages/KnowledgeView';
import { AuditView } from './pages/AuditView';
import { SettingsView } from './pages/SettingsView';
import { RegulatoryClockView } from './pages/RegulatoryClockView';
import { UserManagementView } from './pages/UserManagementView';
import { ScenarioWorkbenchView } from './pages/ScenarioWorkbenchView';
import { Login } from './pages/Login';

import { ChangePasswordModal } from './components/ChangePasswordModal';
import { ScenarioModal } from './components/ScenarioModal';
import { PendingApprovalsModal } from './components/PendingApprovalsModal';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user } = useAuth();
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
};

const LeadRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, isLead } = useAuth();
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  if (!isLead) {
    return <Navigate to="/dashboard" replace />;
  }
  return <>{children}</>;
};

const AppLayout: React.FC = () => {
  const location = useLocation();
  const isPublicPage =
    location.pathname === '/' || location.pathname === '/demo' || location.pathname === '/login';
  const { user } = useAuth();

  const [isSidebarOpen, setIsSidebarOpen] = useState(false);
  const [isScenarioModalOpen, setIsScenarioModalOpen] = useState(false);
  const [isApprovalsModalOpen, setIsApprovalsModalOpen] = useState(false);

  if (portfolio && location.pathname !== '/' && location.pathname !== '/demo') {
    return <Navigate to="/" replace />;
  }

  // If public route, render standalone public views
  if (isPublicPage) {
    return (
      <div className="min-h-screen bg-[#F8FAFC] text-slate-900 flex flex-col font-sans">
        <main className="flex-1 w-full">
          <Routes>
            <Route path="/" element={<Landing />} />
            <Route path="/demo" element={<LiveDemo />} />
            <Route path="/login" element={<Login />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    );
  }

  if (!user) return <Navigate to="/login" replace />;
  if (user.must_change_password) {
    return <ChangePasswordModal isOpen={true} onClose={() => {}} isMandatory={true} />;
  }

  // Authenticated Shell: Top Header + Left Sidebar + Main Content Area
  return (
    <div className="min-h-screen flex flex-col font-sans bg-[#F8FAFC]">
      {/* Top Header */}
      <Header
        onToggleSidebar={() => setIsSidebarOpen(!isSidebarOpen)}
        isSidebarOpen={isSidebarOpen}
        onOpenApprovalsModal={() => setIsApprovalsModalOpen(true)}
      />

      {/* Body Layout: Left Sidebar + Main Content Area */}
      <div className="flex-1 flex overflow-hidden">
        <Sidebar
          isOpen={isSidebarOpen}
          onClose={() => setIsSidebarOpen(false)}
          onOpenScenarioModal={() => setIsScenarioModalOpen(true)}
          onOpenApprovalsModal={() => setIsApprovalsModalOpen(true)}
        />

        <main
          className="flex-1 min-w-0 overflow-y-auto bg-[#F8FAFC] text-slate-900 px-4 sm:px-6 lg:px-8 py-6 w-full"
        >
          <div className="max-w-7xl mx-auto">
            <Routes>
              {/* Authenticated Routes */}
              <Route
                path="/dashboard"
                element={
                  <ProtectedRoute>
                    <Dashboard />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/incidents"
                element={
                  <ProtectedRoute>
                    <IncidentsList />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/incidents/:id"
                element={
                  <ProtectedRoute>
                    <IncidentView />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/scenarios/:scenarioId"
                element={
                  <ProtectedRoute>
                    <ScenarioWorkbenchView />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/clock"
                element={

                  <ProtectedRoute>
                    <RegulatoryClockView />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/knowledge"
                element={
                  <ProtectedRoute>
                    <KnowledgeView />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/audit"
                element={
                  <ProtectedRoute>
                    <AuditView />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/settings"
                element={
                  <ProtectedRoute>
                    <SettingsView />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/user-management"
                element={
                  <LeadRoute>
                    <UserManagementView />
                  </LeadRoute>
                }
              />

              {/* Legacy Compatibility Redirects */}
              <Route path="/simulation" element={<Navigate to="/incidents" replace />} />
              <Route path="/infrastructure" element={<Navigate to="/incidents" replace />} />
              <Route path="/bank" element={<Navigate to="/incidents" replace />} />
              <Route path="/compliance" element={<Navigate to="/clock" replace />} />
              <Route path="/reports" element={<Navigate to="/incidents" replace />} />

              {/* Fallback */}
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
            </Routes>
          </div>
        </main>
      </div>

      {/* Global Modals */}
      <ScenarioModal
        isOpen={isScenarioModalOpen}
        onClose={() => setIsScenarioModalOpen(false)}
      />

      <PendingApprovalsModal
        isOpen={isApprovalsModalOpen}
        onClose={() => setIsApprovalsModalOpen(false)}
      />

    </div>
  );
};

export const App: React.FC = () => {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <ToastProvider>
          <Router>
            <AppLayout />
          </Router>
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>
  );
};

export default App;
