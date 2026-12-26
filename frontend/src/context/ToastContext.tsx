import React, { createContext, useContext, useState, useCallback, useRef, useEffect } from 'react';
import { CheckCircle2, AlertCircle, AlertTriangle, Info, X } from 'lucide-react';

export type ToastType = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
  id: string;
  type: ToastType;
  title: string;
  message?: string;
  duration?: number;
}

interface ToastContextType {
  toasts: ToastItem[];
  addToast: (toast: Omit<ToastItem, 'id'>) => string;
  removeToast: (id: string) => void;
  success: (titleOrMsg: string, maybeMsg?: string, duration?: number) => string;
  error: (titleOrMsg: string, maybeMsg?: string, duration?: number) => string;
  warning: (titleOrMsg: string, maybeMsg?: string, duration?: number) => string;
  info: (titleOrMsg: string, maybeMsg?: string, duration?: number) => string;
}

const ToastContext = createContext<ToastContextType | undefined>(undefined);

const DEFAULT_DURATIONS: Record<ToastType, number> = {
  success: 4000,
  error: 6000,
  warning: 5000,
  info: 4000,
};

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());

  const removeToast = useCallback((id: string) => {
    const timer = timersRef.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const addToast = useCallback(
    (toast: Omit<ToastItem, 'id'>) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).substring(2, 9)}`;
      const duration = toast.duration ?? DEFAULT_DURATIONS[toast.type];

      const newToast: ToastItem = { ...toast, id, duration };
      setToasts((prev) => [...prev, newToast]);

      if (duration > 0) {
        const timer = setTimeout(() => {
          removeToast(id);
        }, duration);
        timersRef.current.set(id, timer);
      }

      return id;
    },
    [removeToast]
  );

  const success = useCallback(
    (titleOrMsg: string, maybeMsg?: string, duration?: number) => {
      if (maybeMsg === undefined) {
        return addToast({ type: 'success', title: 'Success', message: titleOrMsg, duration });
      }
      return addToast({ type: 'success', title: titleOrMsg, message: maybeMsg, duration });
    },
    [addToast]
  );

  const error = useCallback(
    (titleOrMsg: string, maybeMsg?: string, duration?: number) => {
      if (maybeMsg === undefined) {
        return addToast({ type: 'error', title: 'Error', message: titleOrMsg, duration });
      }
      return addToast({ type: 'error', title: titleOrMsg, message: maybeMsg, duration });
    },
    [addToast]
  );

  const warning = useCallback(
    (titleOrMsg: string, maybeMsg?: string, duration?: number) => {
      if (maybeMsg === undefined) {
        return addToast({ type: 'warning', title: 'Warning', message: titleOrMsg, duration });
      }
      return addToast({ type: 'warning', title: titleOrMsg, message: maybeMsg, duration });
    },
    [addToast]
  );

  const info = useCallback(
    (titleOrMsg: string, maybeMsg?: string, duration?: number) => {
      if (maybeMsg === undefined) {
        return addToast({ type: 'info', title: 'Notice', message: titleOrMsg, duration });
      }
      return addToast({ type: 'info', title: titleOrMsg, message: maybeMsg, duration });
    },
    [addToast]
  );

  useEffect(() => {
    return () => {
      timersRef.current.forEach((timer) => clearTimeout(timer));
      timersRef.current.clear();
    };
  }, []);

  const getIcon = (type: ToastType) => {
    switch (type) {
      case 'success':
        return <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />;
      case 'error':
        return <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />;
      case 'warning':
        return <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />;
      case 'info':
      default:
        return <Info className="w-4 h-4 text-blue-600 shrink-0" />;
    }
  };

  const getBorderColor = (type: ToastType) => {
    switch (type) {
      case 'success':
        return 'border-emerald-200 bg-white';
      case 'error':
        return 'border-rose-200 bg-white';
      case 'warning':
        return 'border-amber-200 bg-white';
      case 'info':
      default:
        return 'border-blue-200 bg-white';
    }
  };

  const getIconContainerStyle = (type: ToastType) => {
    switch (type) {
      case 'success':
        return 'bg-emerald-50 border-emerald-200/80';
      case 'error':
        return 'bg-rose-50 border-rose-200/80';
      case 'warning':
        return 'bg-amber-50 border-amber-200/80';
      case 'info':
      default:
        return 'bg-blue-50 border-blue-200/80';
    }
  };

  return (
    <ToastContext.Provider
      value={{
        toasts,
        addToast,
        removeToast,
        success,
        error,
        warning,
        info,
      }}
    >
      {children}

      {/* Reusable Toast Notification Container */}
      <div
        aria-live="polite"
        className="fixed top-4 right-4 z-[100] flex flex-col space-y-2 pointer-events-none max-w-sm w-full px-4 sm:px-0"
      >
        {toasts.map((toast) => (
          <div
            key={toast.id}
            role={toast.type === 'error' ? 'alert' : 'status'}
            className={`pointer-events-auto rounded-xl border p-3.5 shadow-xl transition-all duration-200 flex items-start space-x-3 ${getBorderColor(
              toast.type
            )}`}
          >
            <div className={`p-1.5 rounded-lg border shrink-0 mt-0.5 ${getIconContainerStyle(toast.type)}`}>
              {getIcon(toast.type)}
            </div>

            <div className="flex-1 min-w-0 pr-1">
              <h4 className="text-xs font-bold text-slate-900 leading-tight">
                {toast.title}
              </h4>
              {toast.message && (
                <p className="text-xs text-slate-600 mt-0.5 leading-relaxed break-words font-sans">
                  {toast.message}
                </p>
              )}
            </div>

            <button
              onClick={() => removeToast(toast.id)}
              className="p-1 text-slate-400 hover:text-slate-600 hover:bg-slate-100 rounded-md transition-colors shrink-0 -mr-1 -mt-1"
              aria-label="Dismiss notification"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
};

export const useToast = (): ToastContextType => {
  const context = useContext(ToastContext);
  if (!context) {
    throw new Error('useToast must be used within a ToastProvider');
  }
  return context;
};
