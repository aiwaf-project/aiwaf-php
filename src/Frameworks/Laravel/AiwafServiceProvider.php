<?php

namespace AIWAF\Frameworks\Laravel;

use Illuminate\Support\ServiceProvider;

class AiwafServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Register bindings if any
    }

    public function boot(): void
    {
        // Can be used to publish aiwaf configuration or resources
    }
}
