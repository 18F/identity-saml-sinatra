git_source(:github) { |repo_name| "https://github.com/#{repo_name}.git" }
source 'https://rubygems.org'

ruby "~> #{File.read(File.join(__dir__, '.ruby-version')).strip}"

gem 'activesupport', '>= 8.1.4.1'
gem 'addressable', '>= 2.10.0'
gem 'aws-sdk-s3', '>= 1.208.0'
gem 'dotenv'
gem 'hashie'
gem 'nokogiri', '>=1.19.5'
gem 'rexml'
gem 'ruby-saml', '>= 1.9.0'
gem 'rack-test', '>= 2.0.0'
gem 'rack', '>= 3.2.9'
gem 'rack-protection', '>= 4.2.2'
gem 'rake'
gem 'rackup'
gem 'sinatra', '>= 3.0.4'
gem 'test-unit'
gem 'puma', '>= 8.1.2'

group :development do
  gem 'pry'
end

group :test do
  gem 'bundler-audit', require: false
  gem 'simplecov', require: false
  gem 'webmock'
end

group :development, :test do
  gem 'rspec'
end
