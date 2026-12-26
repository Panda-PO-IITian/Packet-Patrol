import React, { useEffect, useRef } from 'react';
import { CheckCircle2, Archive, Trash2, Info, X, Loader2 } from 'lucide-react';

export type ConfirmVariant = 'calm' | 'amber' | 'danger' | 'warning' | 'primary' | 'success';

export interface ConfirmDialogProps {
  isOpen: boolean;
  title: string;
  description?: React.ReactNode;
  message?: React.ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  icon?: React.ReactNode;
  variant?: ConfirmVariant;
  isLoading?: boolean;
  disabled?: boolean;
  meta?: React.ReactNode;
  closeOnBackdropClick?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

export const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  isOpen,
  title,
  description,
  message,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  icon,
  variant = 'primary',
  isLoading = false,
  disabled = false,
  meta,
  closeOnBackdropClick = false,
  onConfirm,
  onCancel,
}) => {
  const dialogRef = useRef<HTMLDivElement>(null);
  const cancelBtnRef = useRef<HTMLButtonElement>(null);

  // Keyboard accessibility: ESC to dismiss when safe
  useEffect(() => {
    if (!isOpen) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !isLoading && !disabled) {
        e.preventDefault();
        onCancel();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, isLoading, disabled, onCancel]);

  // Focus management: Focus cancel or container when opened
  useEffect(() => {
    if (isOpen) {
      // Focus cancel button or dialog surface to prevent background keyboard traps
      const timer = setTimeout(() => {
        if (cancelBtnRef.current) {
          cancelBtnRef.current.focus();
        } else if (dialogRef.current) {
          dialogRef.current.focus();
        }
      }, 50);
      return () => clearTimeout(timer);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const content = message || description;

  const getVariantStyles = () => {
    switch (variant) {
      case 'calm':
      case 'success':
        return {
          iconBg: 'bg-emerald-100 text-emerald-800 border-emerald-200',
          defaultIcon: <CheckCircle2 className="w-5 h-5" />,
          confirmBtn:
            'bg-emerald-600 hover:bg-emerald-700 text-white focus:ring-emerald-500/20 shadow-xs',
          calloutBg: 'bg-emerald-50/70 border-emerald-200 text-emerald-900',
        };
      case 'amber':
      case 'warning':
        return {
          iconBg: 'bg-amber-100 text-amber-800 border-amber-200',
          defaultIcon: <Archive className="w-5 h-5" />,
          confirmBtn:
            'bg-amber-600 hover:bg-amber-700 text-white focus:ring-amber-500/20 shadow-xs',
          calloutBg: 'bg-amber-50/70 border-amber-200 text-amber-900',
        };
      case 'danger':
        return {
          iconBg: 'bg-rose-100 text-rose-800 border-rose-200',
          defaultIcon: <Trash2 className="w-5 h-5" />,
          confirmBtn:
            'bg-rose-600 hover:bg-rose-700 text-white focus:ring-rose-500/20 shadow-xs',
          calloutBg: 'bg-rose-50/70 border-rose-200 text-rose-900',
        };
      case 'primary':
      default:
        return {
          iconBg: 'bg-blue-100 text-blue-800 border-blue-200',
          defaultIcon: <Info className="w-5 h-5" />,
          confirmBtn:
            'bg-blue-600 hover:bg-blue-700 text-white focus:ring-blue-500/20 shadow-xs',
          calloutBg: 'bg-blue-50/70 border-blue-200 text-blue-900',
        };
    }
  };

  const styles = getVariantStyles();

  const handleBackdropClick = (e: React.MouseEvent<HTMLDivElement>) => {
    if (e.target === e.currentTarget && closeOnBackdropClick && !isLoading && !disabled) {
      onCancel();
    }
  };

  const handleConfirmClick = async () => {
    if (isLoading || disabled) return;
    await onConfirm();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-xs"
      onClick={handleBackdropClick}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-dialog-title"
        aria-describedby="confirm-dialog-description"
        tabIndex={-1}
        className="bg-white rounded-xl shadow-2xl border border-slate-200 max-w-lg w-full overflow-hidden animate-in fade-in zoom-in-95 duration-150 outline-none"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="p-5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
          <div className="flex items-center space-x-2.5">
            <div className={`p-2 rounded-lg border ${styles.iconBg}`}>
              {icon || styles.defaultIcon}
            </div>
            <div>
              <h2 id="confirm-dialog-title" className="text-base font-bold text-slate-900">
                {title}
              </h2>
              {meta && (
                <div className="text-xs text-slate-500 font-mono mt-0.5">
                  {meta}
                </div>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onCancel}
            disabled={isLoading || disabled}
            className="p-1 rounded-md text-slate-400 hover:text-slate-600 hover:bg-slate-200 transition-colors disabled:opacity-50"
            aria-label="Close dialog"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Content Body */}
        <div className="p-6 space-y-4">
          <div
            id="confirm-dialog-description"
            className={`p-3.5 rounded-lg border text-xs leading-relaxed ${styles.calloutBg}`}
          >
            {content}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="p-4 bg-slate-50 border-t border-slate-200 flex items-center justify-end space-x-3">
          <button
            ref={cancelBtnRef}
            type="button"
            onClick={onCancel}
            disabled={isLoading || disabled}
            className="px-4 py-2 border border-slate-300 text-slate-700 hover:bg-white rounded-lg text-xs font-semibold transition-colors disabled:opacity-50"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            onClick={handleConfirmClick}
            disabled={isLoading || disabled}
            className={`inline-flex items-center space-x-1.5 px-4 py-2 rounded-lg text-xs font-semibold transition-colors disabled:opacity-50 ${styles.confirmBtn}`}
          >
            {isLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>{confirmLabel}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
