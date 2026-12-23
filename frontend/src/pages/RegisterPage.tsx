import React, { useState, FormEvent } from 'react';
import { InputField } from '../components/forms/InputField';
import { authService } from '../services/authService';
import { RegisterRequest } from '../types/auth';

const UK_PHONE_REGEX = /^(?:(?:\+44\s?|0)(?:7\d{3}\s?\d{6}|[1-9]\d{2,4}\s?\d{3,6}))$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const RegisterPage: React.FC = () => {
  const [formData, setFormData] = useState<RegisterRequest>({
    fullName: '',
    email: '',
    ukPhoneNumber: '',
    password: '',
    passwordConfirmation: '',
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

    if (!formData.fullName.trim()) {
      newErrors.fullName = 'Full name is required.';
    }

    if (!formData.email.trim()) {
      newErrors.email = 'Email address is required.';
    } else if (!EMAIL_REGEX.test(formData.email)) {
      newErrors.email = 'Please enter a valid email address.';
    }

    if (!formData.ukPhoneNumber.trim()) {
      newErrors.ukPhoneNumber = 'UK phone number is required.';
    } else if (!UK_PHONE_REGEX.test(formData.ukPhoneNumber)) {
      newErrors.ukPhoneNumber = 'Please enter a valid UK phone number (e.g., 07123456789 or +447123456789).';
    }

    if (!formData.password) {
      newErrors.password = 'Password is required.';
    } else if (formData.password.length < 8) {
      newErrors.password = 'Password must be at least 8 characters long.';
    }

    if (formData.password !== formData.passwordConfirmation) {
      newErrors.passwordConfirmation = 'Passwords do not match.';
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
      const response = await authService.register(formData);

      if (response.success) {
        setIsSuccess(true);
      } else {
        if (response.errors) {
          setErrors(response.errors);
        }
        setApiError(response.message || 'Registration failed. Please try again.');
      }
    } catch (error) {
      setApiError('An unexpected error occurred. Please try again later.');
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
    <div className="max-w-md mx-auto mt-12 p-6 bg-white rounded-lg shadow-md">
      <h2 className="text-2xl font-bold text-gray-800 mb-6 text-center">Create Your Account</h2>

      {apiError && (
        <div className="mb-4 p-3 bg-red-50 border border-red-200 text-red-700 text-sm rounded-md" role="alert">
          {apiError}
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        <InputField
          label="Full Name"
          id="fullName"
          type="text"
          value={formData.fullName}
          onChange={handleChange}
          error={errors.fullName}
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
          id="ukPhoneNumber"
          type="tel"
          value={formData.ukPhoneNumber}
          onChange={handleChange}
          error={errors.ukPhoneNumber}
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
          placeholder="••••••••"
          disabled={isLoading}
        />

        <InputField
          label="Confirm Password"
          id="passwordConfirmation"
          type="password"
          value={formData.passwordConfirmation}
          onChange={handleChange}
          error={errors.passwordConfirmation}
          requiredIndicator
          placeholder="••••••••"
          disabled={isLoading}
        />

        <button
          type="submit"
          disabled={isLoading}
          className={`w-full py-2 px-4 border border-transparent rounded-md shadow-sm text-white font-medium bg-blue-600 hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 ${
            isLoading ? 'opacity-50 cursor-not-allowed' : ''
          }`}
        >
          {isLoading ? 'Creating Account...' : 'Register'}
        </button>
      </form>
    </div>
  );
};