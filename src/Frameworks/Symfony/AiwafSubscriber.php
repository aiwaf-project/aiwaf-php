<?php

namespace AIWAF\Frameworks\Symfony;

use AIWAF\AIWAF;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

class AiwafSubscriber implements EventSubscriberInterface
{
    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        // Run AIWAF core engine protections
        AIWAF::protect();
    }

    public static function getSubscribedEvents(): array
    {
        // Run as early as possible before routing
        return [
            KernelEvents::REQUEST => ['onKernelRequest', 4096],
        ];
    }
}
