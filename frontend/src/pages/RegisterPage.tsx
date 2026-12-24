import React, { useState } from 'react';
import type { FormEvent } from 'react';
import { InputField } from '../components/forms/InputField';
import { authService } from '../services/authService';
import type { RegisterRequest } from '../types/auth';
import { ApiError } from '../services/api';

const UK_PHONE_REGEX = /^(?:(?:\+44\s?|0)(?:7\d{3}\s?\d{6}|[1-9]\d{2,4}\s?\d{3,6}))$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export default function RegisterPage() {
  const [formData, setFormData] = useState<RegisterRequest>({
    name: '',
    email: '',
    phone_number: '',
    password: '',
    confirm_password: '',
  });

  const [errors, setErrors] = useState<Record<string, string>>({});
  const [apiError, setApiError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isSuccess, setIsSuccess] = useState<boolean>(false);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const { id, value } = e.target;
    setFormData((prev) => ({ ...prev, [id]: value }));
    if (errors[id]) {
      setErrors((prev) => ({ ...prev, [id]: '' }));
    }
  };

  const validate = (): boolean => {
    const newErrors: Record<string, string> = {};

    if (!formData.name.trim()) {
      newErrors.name = 'Name must contain at least 2 characters.';
    } else if (formData.name.trim().length < 2) {
      newErrors.name = 'Name must contain at least 2 characters.';
    }

    if (!formData.email.trim()) {
      newErrors.email = 'Email address is required.';
    } else if (!EMAIL_REGEX.test(formData.email)) {
      newErrors.email = 'Please enter a valid email address.';
    }

    if (!formData.phone_number.trim()) {
      newErrors.phone_number = 'UK phone number is required.';
    } else if (!UK_PHONE_REGEX.test(formData.phone_number)) {
      newErrors.phone_number = 'Please enter a valid UK phone number (e.g., 07123456789 or +447123456789).';
    }

    if (!formData.password) {
      newErrors.password = 'Password is required.';
    } else {
      if (formData.password.length < 12) {
        newErrors.password = 'Password must contain at least 12 characters.';
      }
      if (!/[A-Z]/.test(formData.password)) {
        newErrors.password = 'Password must contain an uppercase letter.';
      }
      if (!/[a-z]/.test(formData.password)) {
        newErrors.password = 'Password must contain a lowercase letter.';
      }
      if (!/\d/.test(formData.password)) {
        newErrors.password = 'Password must contain a number.';
      }
      if (!/[^A-Za-z0-9]/.test(formData.password)) {
        newErrors.password = 'Password must contain a special character.';
      }
    }

    if (formData.password !== formData.confirm_password) {
      newErrors.confirm_password = 'Passwords do not match.';
    }

    setErrors(newErrors);
    return Object.keys(newErrors).length === 0;
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setApiError(null);

    if (!validate()) {
      return;
    }

    setIsLoading(true);

    try {
      await authService.register(formData);
      setIsSuccess(true);
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.errors) {
          setErrors(error.errors);
        } else {
          setApiError(error.message);
        }
      } else {
        setApiError(
          error instanceof Error
            ? error.message
            : 'Registration failed. Please try again.'
        );
      }
    } finally {
      setIsLoading(false);
    }
  };

  if (isSuccess) {
    return (
      <div className="max-w-md mx-auto mt-12 p-6 bg-white rounded-lg shadow-md text-center">
        <h2 className="text-2xl font-bold text-green-600 mb-2">Registration Successful!</h2>
        <p className="text-gray-600 mb-4">
          Your account has been successfully created. You can now log in with your credentials.
        </p>
      </div>
    );
  }

  return (
    <div className="max-w-md mx-auto mt-12 p-6 bg-white rounded-lg shadow-md text-left">
      <h2 className="text-2xl font-bold text-gray-800 mb-6 text-center">Create Your Account</h2>

      {apiError && (
        <div className="mb-4 p-3 bg-red-50 border border-red-200 text-red-700 text-sm rounded-md" role="alert">
          {apiError}
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        <InputField
          label="Full Name"
          id="name"
          type="text"
          value={formData.name}
          onChange={handleChange}
          error={errors.name}
          requiredIndicator
          placeholder="John Doe"
          disabled={isLoading}
        />

        <InputField
          label="Email Address"
          id="email"
          type="email"
          value={formData.email}
          onChange={handleChange}
          error={errors.email}
          requiredIndicator
          placeholder="john.doe@example.com"
          disabled={isLoading}
        />

        <InputField
          label="UK Phone Number"
          id="phone_number"
          type="tel"
          value={formData.phone_number}
          onChange={handleChange}
          error={errors.phone_number}
          requiredIndicator
          placeholder="07123 456789 or +447123456789"
          disabled={isLoading}
        />

        <InputField
          label="Password"
          id="password"
          type="password"
          value={formData.password}
          onChange={handleChange}
          error={errors.password}
          requiredIndicator
          placeholder="••••••••••••"
          disabled={isLoading}
        />

        <InputField
          label="Confirm Password"
          id="confirm_password"
          type="password"
          value={formData.confirm_password}
          onChange={handleChange}
          error={errors.confirm_password}
          requiredIndicator
          placeholder="••••••••••••"
          disabled={isLoading}
        />

        <button
          type="submit"
          disabled={isLoading}
          className={`w-full mt-4 py-2 px-4 border border-transparent rounded-md shadow-sm text-white font-medium bg-blue-600 hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 ${
            isLoading ? 'opacity-50 cursor-not-allowed' : ''
          }`}
        >
          {isLoading ? 'Creating Account...' : 'Register'}
        </button>
      </form>
    </div>
  );
};